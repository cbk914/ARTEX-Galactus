//go:build windows

package server

import (
	"context"
	"errors"
	"os"
)

// Native Windows private staging remains fail-closed pending ACL verification.
func acquirePrivateUploadFileLock(context.Context, *os.Root) (func(), error) {
	return nil, errors.New("private upload admission requires a Linux-native file lock")
}
