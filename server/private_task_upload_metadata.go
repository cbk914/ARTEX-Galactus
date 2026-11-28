package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/sandboxbroker"
)

const privateUploadMetadataLimit = 4096

type privateTaskUploadMetadata struct {
	ID            string `json:"id"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}

func validPrivateUploadID(id string) bool {
	if len(id) != 32 {
		return false
	}
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == id
}

// writePrivateTaskUploadMetadata publishes a server-generated, task-bound
// reference only after the complete file is staged. The caller removes both
// entries if a later file in the same request fails.
func writePrivateTaskUploadMetadata(root *os.Root, taskID, explorationID int64, attachment chatAttachment) (string, error) {
	if taskID <= 0 || explorationID <= 0 || !sandboxbroker.ValidCampaignUploadName(attachment.Name) || attachment.Path != "uploads/"+attachment.Name || attachment.Size < 0 || attachment.Size > maxChatUpload || len(attachment.SHA256) != 64 {
		return "", errors.New("invalid private upload metadata")
	}
	if digest, err := hex.DecodeString(attachment.SHA256); err != nil || len(digest) != 32 || hex.EncodeToString(digest) != attachment.SHA256 {
		return "", errors.New("invalid private upload digest")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(token[:])
	meta := privateTaskUploadMetadata{ID: id, TaskID: taskID, ExplorationID: explorationID, Name: attachment.Name, Size: attachment.Size, SHA256: attachment.SHA256}
	data, err := json.Marshal(meta)
	if err != nil || len(data) > privateUploadMetadataLimit {
		return "", errors.New("private upload metadata exceeds its limit")
	}
	path := filepath.Join("metadata", id+".json")
	file, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	n, writeErr := file.Write(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = root.Remove(path)
		return "", err
	}
	return id, nil
}

func readPrivateTaskUploadMetadata(root *os.Root, id string) (privateTaskUploadMetadata, error) {
	var meta privateTaskUploadMetadata
	if !validPrivateUploadID(id) {
		return meta, errors.New("invalid private upload reference")
	}
	path := filepath.Join("metadata", id+".json")
	selected, err := root.Lstat(path)
	if err != nil || !selected.Mode().IsRegular() || !privateUploadSingleLink(selected) || selected.Size() < 0 || selected.Size() > privateUploadMetadataLimit {
		return meta, errors.New("private upload metadata is not a bounded regular file")
	}
	file, err := openWorkspaceCandidate(root, path)
	if err != nil {
		return meta, err
	}
	actual, statErr := file.Stat()
	if statErr != nil || !actual.Mode().IsRegular() || !privateUploadSingleLink(actual) || !os.SameFile(selected, actual) || actual.Size() != selected.Size() {
		file.Close()
		return meta, errors.New("private upload metadata changed at open")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, privateUploadMetadataLimit+1))
	final, finalErr := file.Stat()
	closeErr := file.Close()
	if err := errors.Join(readErr, finalErr, closeErr); err != nil {
		return meta, err
	}
	if !privateUploadSingleLink(final) || !os.SameFile(selected, final) || final.Size() != selected.Size() || !final.ModTime().Equal(selected.ModTime()) || int64(len(data)) != selected.Size() || json.Unmarshal(data, &meta) != nil || meta.ID != id {
		return meta, errors.New("invalid private upload metadata")
	}
	return meta, nil
}

// validatePrivateTaskChatAttachmentsRoot binds client references to durable
// server-owned metadata before the existing confined content/digest check.
func validatePrivateTaskChatAttachmentsRoot(ctx context.Context, root *os.Root, taskID, explorationID int64, attachments []chatAttachment) ([]chatAttachment, error) {
	if len(attachments) > maxChatAttachmentsPerMessage {
		return nil, errors.New("too many attachments")
	}
	claimed := make([]chatAttachment, 0, len(attachments))
	seen := make(map[string]bool, len(attachments))
	for _, attachment := range attachments {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[attachment.ID] {
			return nil, errors.New("duplicate private upload reference")
		}
		seen[attachment.ID] = true
		meta, err := readPrivateTaskUploadMetadata(root, attachment.ID)
		if err != nil {
			return nil, err
		}
		if meta.TaskID != taskID || meta.ExplorationID != explorationID || !sandboxbroker.ValidCampaignUploadName(meta.Name) || meta.Size < 0 || meta.Size > maxChatUpload ||
			meta.Name != attachment.Name || attachment.Path != "uploads/"+meta.Name || meta.Size != attachment.Size || meta.SHA256 != attachment.SHA256 || strings.ContainsAny(meta.Name, `/\`) {
			return nil, fmt.Errorf("private upload reference does not match its task or metadata")
		}
		claimed = append(claimed, attachment)
	}
	canonical, err := validateSandboxChatAttachmentsRoot(ctx, root, claimed)
	if err != nil {
		return nil, err
	}
	for i := range canonical {
		canonical[i].ID = claimed[i].ID
	}
	return canonical, nil
}
