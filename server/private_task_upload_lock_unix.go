//go:build !windows

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"
)

const privateUploadAdmissionLock = ".upload-admission.lock"

// acquirePrivateUploadFileLock serializes quota admission and publication
// across ARTEX processes sharing the same Linux-native task upload volume.
func acquirePrivateUploadFileLock(ctx context.Context, root *os.Root) (func(), error) {
	file, err := root.OpenFile(privateUploadAdmissionLock, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		file, err = root.OpenFile(privateUploadAdmissionLock, os.O_RDWR, 0)
	}
	if err != nil {
		return nil, err
	}
	selected, statErr := root.Lstat(privateUploadAdmissionLock)
	opened, openErr := file.Stat()
	if statErr != nil || openErr != nil || !selected.Mode().IsRegular() || !opened.Mode().IsRegular() ||
		!os.SameFile(selected, opened) || opened.Mode().Perm() != 0o600 || !evidenceOwnedByServer(opened) {
		_ = file.Close()
		return nil, errors.New("private upload admission lock is unsafe")
	}
	if stat, ok := opened.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		_ = file.Close()
		return nil, errors.New("private upload admission lock is linked")
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			return nil, err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if err := ctx.Err(); err != nil {
				_ = file.Close()
				return nil, err
			}
			return func() { _ = file.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = file.Close()
			return nil, fmt.Errorf("lock private upload admission: %w", err)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = file.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
