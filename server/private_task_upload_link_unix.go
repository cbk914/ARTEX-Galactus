//go:build !windows

package server

import (
	"os"
	"syscall"
)

// Private upload files must have no second name, even outside the protected
// directory. A separate hardlink could mutate bytes or metadata after review.
func privateUploadSingleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
