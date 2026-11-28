//go:build windows

package server

import "os"

// Native Windows private upload staging remains fail-closed until ACL and
// link-count verification are available.
func privateUploadSingleLink(os.FileInfo) bool { return false }
