package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

const privateTaskUploadsDir = "private-task-uploads"

// openPrivateTaskUploadRoot keeps isolated task uploads outside the executor's
// run directory. Every ancestor is checked before the upload root is opened.
func openPrivateTaskUploadRoot(dataDir string, taskID, explorationID int64, create bool) (*os.Root, error) {
	if taskID <= 0 || explorationID <= 0 {
		return nil, fmt.Errorf("invalid private upload authority")
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	base, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	baseInfo, statErr := base.Stat()
	closeErr := base.Close()
	if err := errors.Join(statErr, closeErr); err != nil {
		return nil, err
	}
	if !baseInfo.IsDir() || baseInfo.Mode().Perm()&0o022 != 0 || !evidenceOwnedByServer(baseInfo) {
		return nil, fmt.Errorf("data directory is not private from executors")
	}
	parts := []string{privateTaskUploadsDir, "tasks", strconv.FormatInt(taskID, 10), strconv.FormatInt(explorationID, 10)}
	for i := range parts {
		rel := filepath.Join(parts[:i+1]...)
		if create {
			if err := root.Mkdir(rel, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, err
			}
		}
		selected, err := os.Lstat(filepath.Join(dataDir, rel))
		if err != nil || !selected.IsDir() || selected.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("private upload directory is unsafe")
		}
		opened, err := root.Open(rel)
		if err != nil {
			return nil, err
		}
		actual, statErr := opened.Stat()
		closeErr := opened.Close()
		if err := errors.Join(statErr, closeErr); err != nil || !actual.IsDir() || !os.SameFile(selected, actual) || actual.Mode().Perm() != 0o700 || !evidenceOwnedByServer(actual) {
			return nil, fmt.Errorf("private upload directory is not private")
		}
	}
	for _, child := range []string{"uploads", "metadata"} {
		rel := filepath.Join(append(parts, child)...)
		if create {
			if err := root.Mkdir(rel, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, err
			}
		}
		selected, err := os.Lstat(filepath.Join(dataDir, rel))
		if err != nil || !selected.IsDir() || selected.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("private upload directory is unsafe")
		}
		opened, err := root.Open(rel)
		if err != nil {
			return nil, err
		}
		actual, statErr := opened.Stat()
		closeErr := opened.Close()
		if err := errors.Join(statErr, closeErr); err != nil || !actual.IsDir() || !os.SameFile(selected, actual) || actual.Mode().Perm() != 0o700 || !evidenceOwnedByServer(actual) {
			return nil, fmt.Errorf("private upload directory is not private")
		}
	}
	return root.OpenRoot(filepath.Join(parts...))
}
