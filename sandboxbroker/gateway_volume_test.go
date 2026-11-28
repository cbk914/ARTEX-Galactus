package sandboxbroker

import (
	"context"
	"strings"
	"testing"
)

func gatewayVolumeSpec() Spec {
	spec := uploadVolumeSpec()
	spec.GatewayVolume = true
	return spec
}

func gatewayVolumeInspect(t *testing.T, spec Spec, labels map[string]string) []byte {
	t.Helper()
	name, err := gatewayVolumeName(spec)
	if err != nil {
		t.Fatal(err)
	}
	return jsonArray(t, map[string]any{"Name": name, "Driver": "local", "Scope": "local", "Labels": labels, "Options": map[string]string{}})
}

func TestGatewayVolumeLifecycleRequiresOwnershipAndPrivateSeed(t *testing.T) {
	spec := gatewayVolumeSpec()
	name, _ := gatewayVolumeName(spec)
	r := &recordingRunner{responses: map[string][]byte{
		"image":          jsonArray(t, map[string]any{"Id": testImage, "Config": map[string]any{"Env": reviewedImageEnv()}}),
		"volume inspect": gatewayVolumeInspect(t, spec, map[string]string{ownershipLabel: spec.Token, ownerLabel: spec.Owner}),
		"volume ls":      []byte(name + "\n"),
	}}
	d := &DockerEngine{runner: r}
	got, err := d.CreateGatewayVolume(context.Background(), spec)
	if err != nil || got != name {
		t.Fatalf("create gateway volume = %q, %v", got, err)
	}
	var seeded bool
	for _, call := range r.calls {
		if call[0] == "run" {
			seeded = true
			for _, flag := range []string{"--network=none", "--read-only", "--cap-drop=ALL", "--cap-add=CHOWN", "--security-opt=no-new-privileges:true", "--user=0:0", "--mount=type=volume,src=" + name + ",dst=/run/artex-gateway"} {
				if !contains(call, flag) {
					t.Fatalf("gateway seed missing %q: %v", flag, call)
				}
			}
			if !strings.Contains(call[len(call)-1], "10001:10001:700") {
				t.Fatalf("gateway directory ownership was not checked: %v", call)
			}
		}
	}
	if !seeded {
		t.Fatal("gateway volume was not prepared")
	}
	if err := d.RemoveGatewayVolume(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	if len(last) != 3 || last[0] != "volume" || last[1] != "rm" || last[2] != name {
		t.Fatalf("gateway volume not removed by verified name: %v", last)
	}
}

func TestGatewayVolumeRejectsForeignLabelsAndDriverOptions(t *testing.T) {
	spec := gatewayVolumeSpec()
	name, _ := gatewayVolumeName(spec)
	for _, tc := range []struct {
		name    string
		labels  map[string]string
		options map[string]string
	}{
		{"foreign token", map[string]string{ownershipLabel: strings.Repeat("d", 64), ownerLabel: spec.Owner}, nil},
		{"foreign owner", map[string]string{ownershipLabel: spec.Token, ownerLabel: strings.Repeat("e", 32)}, nil},
		{"extra label", map[string]string{ownershipLabel: spec.Token, ownerLabel: spec.Owner, "extra": "value"}, nil},
		{"driver options", map[string]string{ownershipLabel: spec.Token, ownerLabel: spec.Owner}, map[string]string{"type": "nfs"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingRunner{responses: map[string][]byte{"volume ls": []byte(name + "\n"), "volume inspect": jsonArray(t, map[string]any{"Name": name, "Driver": "local", "Scope": "local", "Labels": tc.labels, "Options": tc.options})}}
			d := &DockerEngine{runner: r}
			if err := d.RemoveGatewayVolume(context.Background(), spec); err == nil {
				t.Fatal("removed unowned or nonlocal gateway volume")
			}
			for _, call := range r.calls {
				if len(call) > 1 && call[0] == "volume" && call[1] == "rm" {
					t.Fatalf("removed foreign volume: %v", call)
				}
			}
		})
	}
}

func TestGatewayVolumeRemovalAfterCrashIsIdempotent(t *testing.T) {
	spec := gatewayVolumeSpec()
	r := &recordingRunner{responses: map[string][]byte{"volume ls": nil}}
	d := &DockerEngine{runner: r}
	if err := d.RemoveGatewayVolume(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 || r.calls[0][1] != "ls" {
		t.Fatalf("missing gateway volume triggered another operation: %v", r.calls)
	}
}

func TestGatewayVolumeRejectsInvalidSpecBeforeDocker(t *testing.T) {
	spec := gatewayVolumeSpec()
	spec.Name = "artex-campaign-../foreign"
	r := &recordingRunner{}
	d := &DockerEngine{runner: r}
	if _, err := d.CreateGatewayVolume(context.Background(), spec); err == nil || len(r.calls) != 0 {
		t.Fatalf("accepted invalid gateway spec: %v %v", err, r.calls)
	}
}
