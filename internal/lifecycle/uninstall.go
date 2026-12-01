package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

const UninstallConfirmation = "uninstall-vaultops-deployment"

type UninstallOptions struct {
	Root            string
	Confirm         string
	RemoveLocalData bool
	ConfirmDataLoss string
	UnitDir         string
	Run             compose.Runner
	NFT             networkpolicy.Executor
}

type UninstallResult struct {
	Deployment       string   `json:"deployment"`
	RemovedUnits     []string `json:"removedUnits,omitempty"`
	PreservedDataDir string   `json:"preservedDataDir,omitempty"`
	LocalDataRemoved bool     `json:"localDataRemoved"`
}

// Uninstall safely stops owned containers, removes owned nftables/bridges/systemd units,
// and preserves vault data and external backup repositories/recovery kits by default.
func Uninstall(ctx context.Context, opts UninstallOptions) (UninstallResult, error) {
	if opts.Confirm != UninstallConfirmation {
		return UninstallResult{}, errors.New("explicit confirmation --confirm " + UninstallConfirmation + " is required")
	}
	if opts.RemoveLocalData && opts.ConfirmDataLoss != RollbackDataLossConfirmation {
		return UninstallResult{}, errors.New("local data removal requires --confirm-data-loss " + RollbackDataLossConfirmation)
	}
	rec, err := deployment.Read(opts.Root)
	if err != nil {
		return UninstallResult{}, fmt.Errorf("cannot read owned deployment: %w", err)
	}
	policy, err := networkpolicy.New(rec.Policy)
	if err != nil {
		return UninstallResult{}, err
	}
	unlock, err := deployment.AcquireLock(opts.Root)
	if err != nil {
		return UninstallResult{}, err
	}
	defer unlock()

	run := opts.Run
	if run == nil {
		run = compose.CommandOutput
	}
	composePath := filepath.Join(opts.Root, compose.ComposeFile)
	if _, err := os.Lstat(composePath); err == nil {
		if _, err := run(ctx, "docker", "compose", "--project-directory", opts.Root, "-f", composePath, "stop"); err != nil {
			return UninstallResult{}, fmt.Errorf("stop owned services: %w", err)
		}
		if _, err := run(ctx, "docker", "compose", "--project-directory", opts.Root, "-f", composePath, "rm", "-f"); err != nil {
			return UninstallResult{}, fmt.Errorf("remove owned containers: %w", err)
		}
	}
	if err := networkpolicy.Rollback(ctx, policy, deployment.PolicyDir(opts.Root), opts.NFT, func(ctx context.Context) error {
		out, err := run(ctx, "docker", "compose", "--project-directory", opts.Root, "-f", composePath, "ps", "-q")
		if err != nil && os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return errors.New("cannot verify owned containers are stopped")
		}
		if len(strings.TrimSpace(string(out))) > 0 {
			return errors.New("owned containers are still running")
		}
		return nil
	}); err != nil && !os.IsNotExist(err) {
		return UninstallResult{}, err
	}
	if err := removeExistingOwnedBridges(ctx, policy, run); err != nil {
		return UninstallResult{}, err
	}
	unitDir := opts.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	removedUnits := removeOwnedUnits(ctx, unitDir, rec.Name, run)

	for _, name := range []string{compose.ComposeFile, compose.CaddyFile, compose.OriginCaddyFile, compose.EnrollmentFile} {
		_ = os.Remove(filepath.Join(opts.Root, name))
	}
	res := UninstallResult{Deployment: rec.Name, RemovedUnits: removedUnits}
	if opts.RemoveLocalData {
		unlock()
		if err := os.RemoveAll(opts.Root); err != nil {
			return res, err
		}
		res.LocalDataRemoved = true
		return res, nil
	}
	res.PreservedDataDir = opts.Root
	return res, nil
}

func removeExistingOwnedBridges(ctx context.Context, p networkpolicy.Policy, run compose.Runner) error {
	out, err := run(ctx, "docker", "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return errors.New("cannot inspect Docker network ownership")
	}
	present := map[string]bool{}
	for _, n := range strings.Fields(string(out)) {
		present[n] = true
	}
	var existing []string
	for _, b := range allOwnedBridges(p) {
		if present[b] {
			existing = append(existing, b)
		}
	}
	if len(existing) == 0 {
		return nil
	}
	return networkpolicy.RemoveEmptyBridges(ctx, p, existing, networkpolicy.Command(run))
}

func allOwnedBridges(p networkpolicy.Policy) []string {
	bridges := []string{p.FrontBridge, p.AppBridge}
	for _, b := range []string{p.RemoteBridge, p.OriginBridge, p.BackupBridge} {
		if b != "" {
			bridges = append(bridges, b)
		}
	}
	return bridges
}

func removeOwnedUnits(ctx context.Context, unitDir, name string, run compose.Runner) []string {
	suffixes := []string{
		"policy.service", "stack.service",
		"enrollment.timer", "enrollment.service",
		"backup.timer", "backup.service",
		"restore-verify.timer", "restore-verify.service",
		"health.timer", "health.service",
		"update.timer", "update.service",
	}
	var removed []string
	for _, sfx := range suffixes {
		unit := "vaultops-" + name + "-" + sfx
		path := filepath.Join(unitDir, unit)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			_, _ = run(ctx, "systemctl", "disable", "--now", unit)
			if os.Remove(path) == nil {
				removed = append(removed, unit)
			}
		}
	}
	if len(removed) > 0 {
		_, _ = run(ctx, "systemctl", "daemon-reload")
	}
	return removed
}
