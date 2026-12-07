package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeDockerBackend points b at a fake Docker API served by h.
func fakeDockerBackend(t *testing.T, b *DockerBackend, h http.HandlerFunc) {
	t.Helper()
	fake := httptest.NewServer(h)
	t.Cleanup(fake.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
}

// Two runners can share one Docker engine (a test stack next to a deployment).
// Recover must adopt only its own instance's containers, and must never remove
// another instance's egress proxy.
func TestDockerRecoverAdoptsOnlyOwnInstance(t *testing.T) {
	containers := []any{
		map[string]any{"Id": "default-proxy", "State": "running", "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelTask: "7", LabelComponent: ComponentProxy}},
		map[string]any{"Id": "default-worker", "State": "running", "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelTask: "7", LabelComponent: ComponentWorker}},
		map[string]any{"Id": "acc-proxy", "State": "running", "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelInstance: "acc", LabelTask: "7", LabelComponent: ComponentProxy}},
		map[string]any{"Id": "acc-worker", "State": "running", "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelInstance: "acc", LabelTask: "8", LabelComponent: ComponentWorker}},
	}
	for _, tc := range []struct {
		instance    string
		wantTasks   int
		wantRemoved string
		keep        []string
	}{
		{instance: "", wantTasks: 1, wantRemoved: "default-proxy", keep: []string{"acc-proxy", "acc-worker"}},
		{instance: "acc", wantTasks: 2, wantRemoved: "acc-proxy", keep: []string{"default-proxy", "default-worker"}},
	} {
		t.Run("instance="+tc.instance, func(t *testing.T) {
			root := t.TempDir()
			b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root, Instance: tc.instance})
			var mu sync.Mutex
			var removed []string
			fakeDockerBackend(t, b, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
					_ = json.NewEncoder(w).Encode(containers)
				case r.Method == http.MethodDelete:
					mu.Lock()
					removed = append(removed, r.URL.Path)
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			})
			n, err := b.Recover(context.Background())
			if err != nil || n != tc.wantTasks {
				t.Fatalf("Recover = %d, %v, want %d tasks", n, err, tc.wantTasks)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(removed) != 1 || removed[0] != "/containers/"+tc.wantRemoved {
				t.Fatalf("removed %v, want only %s", removed, tc.wantRemoved)
			}
			for _, id := range tc.keep {
				for _, tc := range b.tasks {
					if tc.workerID == id || tc.proxyID == id {
						t.Fatalf("adopted another instance's container %s", id)
					}
				}
			}
		})
	}
}

func TestDockerInstanceNamesAndLabels(t *testing.T) {
	def := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir()})
	if got := def.containerName("worker", "5"); got != "artex-worker-5" {
		t.Fatalf("default worker name = %q", got)
	}
	if _, ok := def.runnerLabels(nil)[LabelInstance]; ok {
		t.Fatal("the default runner labelled its resources with an instance")
	}
	acc := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), Instance: "acc"})
	if got := acc.containerName("egress", "5"); got != "artex-acc-egress-5" {
		t.Fatalf("instance proxy name = %q", got)
	}
	labels := acc.runnerLabels(map[string]string{LabelTask: "5"})
	if labels[LabelInstance] != "acc" || labels[LabelManagedBy] != ManagedByRunner || labels[LabelTask] != "5" {
		t.Fatalf("instance labels = %v", labels)
	}
	if !acc.ownsInstance(labels) || def.ownsInstance(labels) {
		t.Fatal("instance ownership is not exclusive")
	}
	if !def.ownsInstance(map[string]string{LabelManagedBy: ManagedByRunner}) || acc.ownsInstance(map[string]string{LabelManagedBy: ManagedByRunner}) {
		t.Fatal("an unlabelled resource must belong only to the default runner")
	}
}

// A container of another instance that holds the requested name is foreign:
// the runner must not remove it to reclaim the name, even when every label of
// its own spec matches (a default runner's spec carries no instance label).
func TestDockerNameHolderOfOtherInstanceIsForeign(t *testing.T) {
	for _, tc := range []struct{ runner, holder string }{{"", "acc"}, {"acc", ""}, {"acc", "other"}} {
		b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), Instance: tc.runner})
		holderLabels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "5", LabelComponent: ComponentWorker}
		if tc.holder != "" {
			holderLabels[LabelInstance] = tc.holder
		}
		fakeDockerBackend(t, b, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/containers/artex-worker-5/json" {
				_ = json.NewEncoder(w).Encode(map[string]any{"Id": "holder", "Config": map[string]any{"Labels": holderLabels}})
				return
			}
			http.NotFound(w, r)
		})
		spec := map[string]any{"Labels": b.runnerLabels(map[string]string{LabelTask: "5", LabelComponent: ComponentWorker})}
		_, err := b.reclaimNameHolder(context.Background(), "artex-worker-5", spec)
		if !errors.Is(err, errForeignNameHolder) {
			t.Fatalf("runner %q, holder %q: err = %v, want a foreign holder", tc.runner, tc.holder, err)
		}
	}
	// The runner's own holder is still reclaimed.
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), Instance: "acc"})
	own := b.runnerLabels(map[string]string{LabelTask: "5", LabelComponent: ComponentWorker})
	fakeDockerBackend(t, b, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": "holder", "Config": map[string]any{"Labels": own}})
	})
	if id, err := b.reclaimNameHolder(context.Background(), "artex-acc-worker-5", map[string]any{"Labels": own}); id != "holder" || !errors.Is(err, errReclaimName) {
		t.Fatalf("own holder: %q, %v", id, err)
	}
}

func TestValidateRunnerInstance(t *testing.T) {
	for _, ok := range []string{"", "acc", "a", "test-stack-2", "0abc"} {
		if err := ValidateRunnerInstance(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"-acc", "Acc", "acc_1", "acc.1", "acc/1", "a b", "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if ValidateRunnerInstance(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
