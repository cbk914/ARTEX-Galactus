package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// These staging ceilings match the broker's campaign upload volume. The
// server-instance mutex and a private file lock serialize admission against
// other requests and processes using the same Linux-native upload volume.
const privateTaskUploadMaxBytes int64 = 2 << 30
const privateTaskUploadMaxFiles = 256

var errPrivateTaskUploadQuota = errors.New("private task upload storage quota exceeded")

func privateTaskUploadUsage(root *os.Root) (int, int64, error) {
	var files, metadata int
	var bytes int64
	for _, child := range []string{"uploads", "metadata"} {
		dir, err := root.Open(child)
		if err != nil {
			return 0, 0, err
		}
		entries, readErr := dir.ReadDir(-1)
		closeErr := dir.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return 0, 0, err
		}
		for _, entry := range entries {
			selected, err := root.Lstat(filepath.Join(child, entry.Name()))
			if err != nil || !selected.Mode().IsRegular() || !privateUploadSingleLink(selected) || selected.Size() < 0 {
				return 0, 0, fmt.Errorf("private upload storage contains an unsafe entry")
			}
			if child == "metadata" {
				metadata++
				if selected.Size() > privateUploadMetadataLimit {
					return 0, 0, fmt.Errorf("private upload metadata exceeds its limit")
				}
				continue
			}
			files++
			if selected.Size() > maxChatUpload || selected.Size() > privateTaskUploadMaxBytes-bytes {
				return 0, 0, errPrivateTaskUploadQuota
			}
			bytes += selected.Size()
		}
	}
	if files > privateTaskUploadMaxFiles || metadata > privateTaskUploadMaxFiles {
		return 0, 0, errPrivateTaskUploadQuota
	}
	if metadata > files {
		files = metadata // count crash leftovers as occupied slots
	}
	return files, bytes, nil
}
