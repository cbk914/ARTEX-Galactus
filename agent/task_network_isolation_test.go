package agent

import (
	"context"
	"testing"
)

func TestTaskNetworkToolsFailClosedWithSandboxRunner(t *testing.T) {
	if got := withTaskWebFetch(context.Background(), nil, "", "", true); len(got) != 0 {
		t.Fatalf("sandbox run exposed %d host WebFetch tools", len(got))
	}
	if taskWebSearchEnabled(true, true) || taskWebSearchEnabled(false, true) {
		t.Fatal("sandbox run enabled host web search")
	}
	ordinary := withTaskWebFetch(context.Background(), nil, "", "", false)
	if len(ordinary) != 1 || ordinary[0].Name() != "WebFetch" {
		t.Fatalf("ordinary run lost WebFetch: %v", ordinary)
	}
	if !taskWebSearchEnabled(true, false) || taskWebSearchEnabled(false, false) {
		t.Fatal("ordinary web-search switch changed")
	}
}
