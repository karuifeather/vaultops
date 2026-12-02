package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/recovery"
)

type applyDeps struct {
	run      preflight.Runner
	nft      networkpolicy.Executor
	boot     func(context.Context, string, string) error
	checkDB  recovery.DatabaseChecker
	progress io.Writer
}

var applyHelp = cmdHelp{
	summary: "Apply a saved plan, configure host isolation, and start local services",
	usage:   "usage: vaultops apply --config FILE --plan FILE --root DIR",
	example: "sudo vaultops apply --config ./vaultops.json --plan /tmp/vaultops-plan.json --root /srv/vaultops/home",
}

var policyRestoreHelp = cmdHelp{
	summary: "Restore and verify recorded owned nftables rules after reboot",
	usage:   "usage: vaultops policy-restore --root DIR",
	example: "sudo vaultops policy-restore --root /srv/vaultops/home",
}

func realApplyDeps(progress io.Writer) applyDeps {
	return applyDeps{run: commandOutput, nft: nftCommand, progress: progress,
		boot: func(ctx context.Context, root, name string) error {
			return installBootUnits(ctx, root, name, commandOutput)
		}}
}

func stepProgress(w io.Writer, msg string) {
	if w != nil {
		_, _ = fmt.Fprintln(w, msg)
	}
}

func runApplyStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	configPath := flags.String("config", "", "configuration file")
	planPath := flags.String("plan", "", "saved plan file")
	root := flags.String("root", "", "deployment root directory")
	required := map[string]bool{"config": true, "plan": true, "root": true}
	if done, code := parseFlags(flags, args, applyHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "apply", applyHelp.usage, reqFlag{"config", *configPath}, reqFlag{"plan", *planPath}, reqFlag{"root", *root}) {
		return 2
	}
	images, err := compose.QualifiedImages()
	if err != nil {
		return write(s.err, fmt.Sprintf("apply blocked: %s", err), 1)
	}
	if os.Geteuid() != 0 {
		return write(s.err, "apply blocked: root privileges are required for owned host policy (retry with sudo)", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := applyWith(ctx, *configPath, *planPath, *root, images, realApplyDeps(s.out)); err != nil {
		return write(s.err, fmt.Sprintf("apply failed: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Owned services started.\nNext: verify deployment health:\n  vaultops status --root %s\n  vaultops doctor --root %s", *root, *root), 0)
}

func apply(ctx context.Context, configPath, planPath, root string, images compose.Images) error {
	return applyWith(ctx, configPath, planPath, root, images, realApplyDeps(nil))
}

func applyWith(ctx context.Context, configPath, planPath, root string, images compose.Images, deps applyDeps) error {
	c, err := config.Read(configPath)
	if err != nil {
		return err
	}
	if c.IsMultihost() {
		return applyMultihostWith(ctx, planPath, root, c, streams{out: deps.progress})
	}
	plan, err := readPlanFile(planPath)
	if err != nil {
		return err
	}
	stepProgress(deps.progress, "[1/4] Verifying plan freshness and preparing deployment root...")
	if err := freshPlan(ctx, configPath, root, c, plan, deps.run); err != nil {
		return err
	}
	policy, err := networkpolicy.New(plan.Policy)
	if err != nil {
		return err
	}
	files, err := compose.RenderWithOptions(compose.RenderOptions{
		Root: root, Policy: policy, Images: images, Hostname: c.EffectiveHostname(),
		DatabaseEngine: c.DatabaseEngine(), HasRemote: c.HasRemoteProvider(),
		TunnelCredentials: c.Networking.Remote.CredentialsFile != "",
	})
	if err != nil {
		return err
	}
	newRecord, err := buildRecord(c, plan, images)
	if err != nil {
		return err
	}
	if err := deployment.PrepareRoot(root); err != nil {
		return err
	}
	unlock, err := deployment.AcquireLock(root)
	if err != nil {
		return err
	}
	defer unlock()
	existing, readErr := deployment.Read(root)
	if readErr == nil {
		return applyExisting(ctx, root, existing, newRecord, policy, files, plan, c, deps)
	}
	if !os.IsNotExist(readErr) {
		return readErr
	}
	restored, err := validateDataRoot(ctx, root, plan, deps.checkDB)
	if err != nil {
		return err
	}
	op, _ := operations.Begin(root, "apply", "prepare")
	if err := deployment.Write(root, newRecord); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return err
	}
	if err := writeConfigFile(root, c, restored); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return err
	}
	if err := prepareDeploymentSecrets(root, c, policy, restored); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return err
	}
	stepProgress(deps.progress, "[2/4] Creating isolated bridges and installing nftables policy...")
	created, err := networkpolicy.EnsureBridges(ctx, policy, networkpolicy.Command(deps.run))
	if err != nil {
		_ = networkpolicy.RemoveEmptyBridges(ctx, policy, created, networkpolicy.Command(deps.run))
		_ = operations.Finish(root, op, "pending", err)
		return err
	}
	if err := networkpolicy.Install(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return fmt.Errorf("policy install incomplete; pending state retained for manual reconciliation: %w", err)
	}
	stepProgress(deps.progress, "[3/4] Writing stack files and installing systemd boot units...")
	if err := writeComposeFiles(root, files, restored); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := deps.boot(ctx, root, c.Metadata.Name); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := restorePostgresIfNeeded(ctx, root, c, deps); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	stepProgress(deps.progress, "[4/4] Verifying policy and starting isolated containers...")
	if err := compose.Start(ctx, root, compose.Runner(deps.run)); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if c.HasRemoteProvider() {
		if _, err := access.EnsureInitialized(root, c.Networking.Remote.Provider, c.EffectiveHostname()); err != nil {
			_ = operations.Finish(root, op, "pending", err)
			return rollbackApply(ctx, root, policy, created, err, deps)
		}
	}
	newRecord.Phase = "applied"
	if err := deployment.Write(root, newRecord); err != nil {
		_ = operations.Finish(root, op, "pending", err)
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	_ = operations.Finish(root, op, "applied", nil)
	return nil
}

func buildRecord(c config.Config, plan planRecord, images compose.Images) (deployment.Record, error) {
	_, digest, found := strings.Cut(images.VaultwardenDigest(), "@")
	if !found {
		return deployment.Record{}, errors.New("qualified Vaultwarden image has no digest")
	}
	_, resticDigest, found := strings.Cut(images.ResticDigest(), "@")
	if !found {
		return deployment.Record{}, errors.New("qualified Restic image has no digest")
	}
	var pgDigest, cfDigest string
	if c.DatabaseEngine() == "postgres" {
		_, pgDigest, found = strings.Cut(images.PostgresDigest(), "@")
		if !found {
			return deployment.Record{}, errors.New("qualified PostgreSQL image has no digest")
		}
	}
	if c.HasRemoteProvider() {
		_, cfDigest, found = strings.Cut(images.CloudflaredDigest(), "@")
		if !found {
			return deployment.Record{}, errors.New("qualified Cloudflared image has no digest")
		}
	}
	rec := deployment.Record{Name: c.Metadata.Name, ConfigDigest: plan.ConfigDigest,
		ImageDigest: digest, ResticDigest: resticDigest,
		DatabaseEngine: c.DatabaseEngine(), PostgresDigest: pgDigest, CloudflaredDigest: cfDigest,
		Policy: plan.Policy, Phase: "pending"}
	if c.DatabaseEngine() == "sqlite" {
		rec.DatabaseEngine = ""
	}
	return rec, rec.Validate()
}

func applyExisting(ctx context.Context, root string, existing, newRecord deployment.Record, policy networkpolicy.Policy, files compose.Files, plan planRecord, c config.Config, deps applyDeps) error {
	if existing.Phase != "applied" || existing.Name != newRecord.Name ||
		existing.ConfigDigest != newRecord.ConfigDigest || existing.Policy != newRecord.Policy ||
		existing.ImageDigest != newRecord.ImageDigest || existing.ResticDigest != newRecord.ResticDigest ||
		existing.DatabaseEngine != newRecord.DatabaseEngine || existing.PostgresDigest != newRecord.PostgresDigest ||
		existing.CloudflaredDigest != newRecord.CloudflaredDigest {
		return errors.New("existing deployment differs from the saved plan; reconcile before apply")
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		return err
	}
	if err := networkpolicy.VerifyBridges(ctx, policy, networkpolicy.Command(deps.run)); err != nil {
		return err
	}
	if err := verifyComposeFiles(root, files); err != nil {
		return err
	}
	if err := verifyConfigFile(root, plan.ConfigDigest); err != nil {
		return err
	}
	if err := ensureServiceDataOwnership(root); err != nil {
		return err
	}
	if err := prepareDeploymentSecrets(root, c, policy, false); err != nil {
		return err
	}
	return compose.Start(ctx, root, compose.Runner(deps.run))
}
