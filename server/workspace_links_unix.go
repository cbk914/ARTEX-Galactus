//go:build !windows

package server

import (
	"os"
	"syscall"
)

func workspaceFileLinkCount(file *os.File) (uint64, error) {
	var stat syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Nlink), nil
}
