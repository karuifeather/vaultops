package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/recovery"
)

func resolveTargetCatalog(opts UpdateOptions) (Catalog, error) {
	if opts.Target != nil {
		return *opts.Target, opts.Target.Validate()
	}
	if opts.CatalogPath != "" {
		return LoadCatalog(opts.CatalogPath)
	}
	return DefaultCatalog(), nil
}

func ensurePreUpdatePoint(ctx context.Context, opts UpdateOptions, cfg config.Config, deps UpdateDeps, now time.Time) (RecoveryPlan, error) {
	var snapID, kitPath, repo string
	if opts.PreUpdateKit != "" {
		sum, err := recovery.InspectKit(opts.PreUpdateKit)
		if err != nil {
			return RecoveryPlan{}, fmt.Errorf("pre-update kit invalid: %w", err)
		}
		if sum.Name != cfg.Metadata.Name || sum.DatabaseEngine != cfg.DatabaseEngine() {
			return RecoveryPlan{}, errors.New("pre-update kit does not match deployment identity or database engine")
		}
		snapID, kitPath, repo = sum.SnapshotID, opts.PreUpdateKit, sum.Repository
	} else {
		if opts.Repository == "" || opts.PasswordFile == "" || opts.KitParent == "" {
			return RecoveryPlan{}, errors.New("pre-update backup requires --repository, --password-file, and --kit-parent (or --pre-update-kit)")
		}
		backupFn := deps.Backup
		if backupFn == nil {
			backupFn = recovery.BackupLocked
		}
		bRes, err := backupFn(ctx, recovery.BackupOptions{
			Root: opts.Root, ConfigPath: filepath.Join(opts.Root, "config.json"),
			Repository: opts.Repository, PasswordFile: opts.PasswordFile, KitParent: opts.KitParent,
			PauseLimit: 2 * time.Minute, RemoteTimeout: 5 * time.Minute, NFT: deps.NFT,
		})
		if err != nil {
			return RecoveryPlan{}, err
		}
		snapID, kitPath, repo = bRes.SnapshotID, bRes.KitPath, opts.Repository
	}
	return RecoveryPlan{
		Deployment:          cfg.Metadata.Name,
		DatabaseEngine:      cfg.DatabaseEngine(),
		PreUpdateSnapshotID: snapID,
		PreUpdateKitPath:    kitPath,
		Repository:          repo,
		CreatedAt:           now,
		DataLossWarning:     fmt.Sprintf("Restoring snapshot %s discards any vault writes created after %s. Inspect staged data and confirm before promoting.", snapID, now.Format(time.RFC3339)),
		Commands: []string{
			fmt.Sprintf("vaultops update rollback --root %s --stage /srv/vaultops/rollback-stage --confirm-data-loss %s", opts.Root, RollbackDataLossConfirmation),
			fmt.Sprintf("vaultops promote --stage /srv/vaultops/rollback-stage --root /srv/vaultops/%s-recovered --confirm %s", cfg.Metadata.Name, recovery.PromotionConfirmation),
		},
	}, nil
}

func defaultIsolatedValidation(ctx context.Context, root string, cfg config.Config, policy networkpolicy.Policy, target Catalog) error {
	return validateIsolatedWithRunner(ctx, root, cfg, policy, target, func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	})
}

func validateIsolatedWithRunner(ctx context.Context, root string, cfg config.Config, policy networkpolicy.Policy, target Catalog, run compose.Runner) error {
	tmp, err := os.MkdirTemp("", "vaultops-update-validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	files, err := compose.RenderWithOptions(compose.RenderOptions{
		Root: root, Policy: policy, Images: target.Images(), Hostname: cfg.EffectiveHostname(),
		DatabaseEngine: cfg.DatabaseEngine(), HasRemote: cfg.HasRemoteProvider(),
		TunnelCredentials: cfg.Networking.Remote.CredentialsFile != "",
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, compose.ComposeFile), []byte(files.Compose), 0600); err != nil {
		return err
	}
	caddyTmp := filepath.Join(tmp, compose.CaddyFile)
	if err := os.WriteFile(caddyTmp, []byte(files.Caddy), 0640); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(caddyTmp, 0, compose.ServiceGID); err != nil {
			return err
		}
	}
	if out, err := run(ctx, "docker", "compose", "-f", filepath.Join(tmp, compose.ComposeFile), "config", "-q"); err != nil {
		return fmt.Errorf("candidate compose config invalid: %s", observability.RedactSingleLine(string(out)))
	}
	if out, err := run(ctx, "docker", "run", "--rm", "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
		"--user", fmt.Sprintf("%d:%d", compose.ServiceUID, compose.ServiceGID),
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
		"-e", "XDG_CONFIG_HOME=/tmp/c", "-e", "XDG_DATA_HOME=/tmp/d",
		"-v", filepath.Join(tmp, compose.CaddyFile)+":/etc/caddy/Caddyfile:ro",
		target.Caddy.Image, "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); err != nil {
		return fmt.Errorf("candidate Caddy validation failed: %s", observability.RedactSingleLine(string(out)))
	}
	if out, err := run(ctx, "docker", "run", "--rm", "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
		"--user", fmt.Sprintf("%d:%d", compose.ServiceUID, compose.ServiceGID),
		target.Vaultwarden.Image, "/vaultwarden", "--version"); err != nil {
		return fmt.Errorf("candidate Vaultwarden check failed: %s", observability.RedactSingleLine(string(out)))
	}
	return nil
}

func applyLiveUpdate(ctx context.Context, root string, cfg config.Config, rec deployment.Record, policy networkpolicy.Policy, target Catalog, deps UpdateDeps) error {
	files, err := compose.RenderWithOptions(compose.RenderOptions{
		Root: root, Policy: policy, Images: target.Images(), Hostname: cfg.EffectiveHostname(),
		DatabaseEngine: cfg.DatabaseEngine(), HasRemote: cfg.HasRemoteProvider(),
		TunnelCredentials: cfg.Networking.Remote.CredentialsFile != "",
	})
	if err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(root, compose.ComposeFile), []byte(files.Compose), 0600); err != nil {
		return err
	}
	rec.ImageDigest = digestOnly(target.Vaultwarden.Image)
	rec.ResticDigest = digestOnly(target.Restic.Image)
	if cfg.DatabaseEngine() == "postgres" {
		rec.PostgresDigest = digestOnly(target.Postgres.Image)
	}
	if cfg.HasRemoteProvider() {
		rec.CloudflaredDigest = digestOnly(target.Cloudflared.Image)
	}
	if err := deployment.Write(root, rec); err != nil {
		return err
	}
	if err := writePrivateJSON(versionsPath(root), target); err != nil {
		return err
	}
	run := deps.Run
	if run == nil {
		run = compose.CommandOutput
	}
	if err := compose.Start(ctx, root, run); err != nil {
		return err
	}
	obsFn := deps.Observe
	retries := 1
	if obsFn == nil {
		obsFn = compose.Observe
		retries = 20
	}
	var lastErr error
	for i := 0; i < retries; i++ {
		obs, err := obsFn(ctx, root, rec.Policy.LANAddress, cfg.EffectiveHostname(), run)
		if err == nil && obs.HTTPS == "verified" &&
			obs.Services[compose.VaultService].State == "running" &&
			obs.Services[compose.ProxyService].State == "running" &&
			(cfg.DatabaseEngine() != "postgres" || obs.Services[compose.DBService].State == "running") {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("post-update health check failed (https=%s)", obs.HTTPS)
		}
		if i+1 < retries {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	return lastErr
}

func emitUpdateEvent(ctx context.Context, root string, cfg config.Config, sev, summary, detail string) {
	_ = observability.Dispatcher{}.Dispatch(ctx, root, cfg, observability.Event{
		Severity: sev, Category: "update", Summary: summary, Detail: detail,
	}, true)
}

func writePrivateJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFile(path, append(data, '\n'), 0600)
}

func writePrivateFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".upd-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readPrivateBytes(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return nil, errors.New("state file is unsafe")
	}
	return os.ReadFile(path)
}
