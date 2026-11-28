//go:build windows

package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceHardlinkGuardOnLocalWindowsVolume(t *testing.T) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		t.Skip("local app data directory is unavailable")
	}
	base, err := os.MkdirTemp(local, "artex-workspace-hardlink-")
	if err != nil {
		t.Skipf("local fixture unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	probe := filepath.Join(base, "probe")
	if err := os.WriteFile(probe, []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(probe)
	if err != nil {
		t.Fatal(err)
	}
	links, err := workspaceFileLinkCount(f)
	f.Close()
	if err != nil || links != 1 {
		t.Fatalf("local volume has unsupported link information: links=%d err=%v", links, err)
	}
	testWorkspaceReadAndDownloadRejectOutsideHardlink(t, base)
}
