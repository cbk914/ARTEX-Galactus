package server

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestHostInteractiveShellToolsRemovedForTaskIsolation(t *testing.T) {
	base := append([]actool.CoreTool{actool.NewBash()}, actool.ShellSessionTools()...)
	filtered := withoutHostShellSessions(base)
	if len(filtered) != 1 || filtered[0].Name() != "Bash" {
		names := make([]string, 0, len(filtered))
		for _, tool := range filtered {
			names = append(names, tool.Name())
		}
		t.Fatalf("isolated tool set still exposes host sessions: %v", names)
	}
	if len(base) != 6 {
		t.Fatalf("Norma interactive tool inventory changed: %d tools", len(base)-1)
	}
}
