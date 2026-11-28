package sandboxbroker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const gatewayHelperLabel = "org.artex.sandbox.helper"

// gatewayVolumeName derives a private socket volume from the journaled sandbox
// identity. The name alone never authorizes a mount or removal.
func gatewayVolumeName(spec Spec) (string, error) {
	if !containerName.MatchString(spec.Name) || !ownershipToken.MatchString(spec.Token) || !brokerOwner.MatchString(spec.Owner) || !pinnedImage.MatchString(spec.Image) {
		return "", errors.New("invalid campaign gateway volume spec")
	}
	return "artex-gateway-" + strings.TrimPrefix(spec.Name, "artex-campaign-"), nil
}

func gatewayHelperName(spec Spec) (string, error) {
	name, err := gatewayVolumeName(spec)
	if err != nil || !spec.GatewayVolume {
		return "", errors.New("campaign gateway volume is not enabled")
	}
	return strings.Replace(name, "artex-gateway-", "artex-gateway-seed-", 1), nil
}

// RemoveGatewayHelper cleans up only a journal-owned, labelled helper. It is
// safe to retry after a broker crash and refuses a name collision.
func (d *DockerEngine) RemoveGatewayHelper(ctx context.Context, spec Spec) error {
	name, err := gatewayHelperName(spec)
	if err != nil {
		return err
	}
	output, err := d.runner.Run(ctx, "ps", "-a", "--no-trunc", "--filter=name=^/"+name+"$", "--format={{.ID}}")
	if err != nil {
		return err
	}
	ids := strings.Fields(string(output))
	if len(ids) == 0 {
		return nil
	}
	if len(ids) != 1 || !containerID.MatchString(ids[0]) {
		return errors.New("ambiguous campaign gateway helper")
	}
	output, err = d.runner.Run(ctx, "inspect", ids[0])
	if err != nil {
		return err
	}
	info, err := decodeOne[containerInfo](output)
	if err != nil {
		return err
	}
	if info.ID != ids[0] || info.Name != "/"+name || info.Config.Labels[ownershipLabel] != spec.Token || info.Config.Labels[ownerLabel] != spec.Owner || info.Config.Labels[gatewayHelperLabel] != "gateway-seed" {
		return errors.New("campaign gateway helper ownership mismatch")
	}
	_, err = d.runner.Run(ctx, "rm", "-f", "-v", ids[0])
	return err
}

func (d *DockerEngine) gatewayVolumePresent(ctx context.Context, spec Spec) (bool, error) {
	name, err := gatewayVolumeName(spec)
	if err != nil {
		return false, err
	}
	output, err := d.runner.Run(ctx, "volume", "ls", "--filter=name=^"+name+"$", "--format={{.Name}}")
	if err != nil {
		return false, err
	}
	listed := strings.Fields(string(output))
	if len(listed) == 0 {
		return false, nil
	}
	if len(listed) != 1 || listed[0] != name {
		return false, errors.New("ambiguous campaign gateway volume name")
	}
	return true, nil
}

func (d *DockerEngine) VerifyGatewayVolume(ctx context.Context, spec Spec) error {
	name, err := gatewayVolumeName(spec)
	if err != nil || !spec.GatewayVolume {
		return errors.New("invalid campaign gateway volume spec")
	}
	output, err := d.runner.Run(ctx, "volume", "inspect", name)
	if err != nil {
		return fmt.Errorf("inspect campaign gateway volume: %w", err)
	}
	info, err := decodeOne[uploadVolumeInfo](output)
	if err != nil {
		return err
	}
	if info.Name != name || info.Driver != "local" || info.Scope != "local" || len(info.Options) != 0 || len(info.Labels) != 2 || info.Labels[ownershipLabel] != spec.Token || info.Labels[ownerLabel] != spec.Owner {
		return errors.New("campaign gateway volume violates ownership policy")
	}
	return nil
}

// CreateGatewayVolume requires a previously journaled spec. A disposable,
// networkless helper assigns only the socket directory to the gateway UID.
// The sandbox later receives this volume read-only.
func (d *DockerEngine) CreateGatewayVolume(ctx context.Context, spec Spec) (string, error) {
	name, err := gatewayVolumeName(spec)
	if err != nil || !spec.GatewayVolume {
		return "", errors.New("invalid campaign gateway volume spec")
	}
	if err := d.CheckImage(ctx, spec.Image); err != nil {
		return "", err
	}
	_, err = d.runner.Run(ctx, "volume", "create", "--driver=local", "--label="+ownershipLabel+"="+spec.Token, "--label="+ownerLabel+"="+spec.Owner, name)
	if err != nil {
		return "", fmt.Errorf("create campaign gateway volume: %w", err)
	}
	if err := d.VerifyGatewayVolume(ctx, spec); err != nil {
		return "", err
	}
	helper, _ := gatewayHelperName(spec)
	args := []string{
		"run", "--rm", "--pull=never", "--name=" + helper,
		"--label=" + ownershipLabel + "=" + spec.Token,
		"--label=" + ownerLabel + "=" + spec.Owner,
		"--label=" + gatewayHelperLabel + "=gateway-seed",
		"--network=none", "--read-only", "--cap-drop=ALL", "--cap-add=CHOWN",
		"--security-opt=no-new-privileges:true", "--user=0:0",
		"--memory=64m", "--memory-swap=64m", "--cpus=0.25", "--pids-limit=16",
		"--mount=type=volume,src=" + name + ",dst=/run/artex-gateway",
		"--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m",
		"--tmpfs=/app/data:rw,nosuid,nodev,noexec,size=1m",
		"--tmpfs=/app/keys:rw,nosuid,nodev,noexec,size=1m",
		"--entrypoint=/bin/sh", spec.Image, "-c",
		"chmod 0700 /run/artex-gateway && chown 10001:10001 /run/artex-gateway && test \"$(stat -c '%u:%g:%a' /run/artex-gateway)\" = 10001:10001:700",
	}
	_, runErr := d.runner.Run(ctx, args...)
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cleanupErr := d.RemoveGatewayHelper(cleanupCtx, spec)
	if runErr != nil || cleanupErr != nil {
		return "", errors.Join(runErr, cleanupErr)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return name, nil
}

// RemoveGatewayVolume refuses to delete a volume whose independent random
// ownership labels or local-driver policy have changed.
func (d *DockerEngine) RemoveGatewayVolume(ctx context.Context, spec Spec) error {
	name, err := gatewayVolumeName(spec)
	if err != nil || !spec.GatewayVolume {
		return errors.New("invalid campaign gateway volume spec")
	}
	present, err := d.gatewayVolumePresent(ctx, spec)
	if err != nil || !present {
		return err
	}
	if err := d.VerifyGatewayVolume(ctx, spec); err != nil {
		return err
	}
	_, err = d.runner.Run(ctx, "volume", "rm", name)
	return err
}
