package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/preflight"
	"vaultops.local/foundation/internal/recovery"
)

type applyDeps struct {
	run     preflight.Runner
	nft     networkpolicy.Executor
	boot    func(context.Context, string, string) error
	checkDB recovery.DatabaseChecker
}

func realApplyDeps() applyDeps {
	return applyDeps{run: commandOutput, nft: nftCommand,
		boot: func(ctx context.Context, root, name string) error {
			return installBootUnits(ctx, root, name, commandOutput)
		}}
}

func runApply(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "configuration file")
	planPath := flags.String("plan", "", "saved plan")
	root := flags.String("root", "", "deployment root")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *configPath == "" || *planPath == "" || *root == "" {
		return write(out, "usage: vaultops apply --config FILE --plan FILE --root DIR", 2)
	}
	images, err := compose.QualifiedImages()
	if err != nil {
		return write(out, fmt.Sprintf("apply blocked: %s", err), 1)
	}
	if os.Geteuid() != 0 {
		return write(out, "apply blocked: root privileges are required for owned host policy", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := apply(ctx, *configPath, *planPath, *root, images); err != nil {
		return write(out, fmt.Sprintf("apply failed: %s", err), 1)
	}
	return write(out, "Owned services started; run status and doctor to verify observed health.", 0)
}

func apply(ctx context.Context, configPath, planPath, root string, images compose.Images) error {
	return applyWith(ctx, configPath, planPath, root, images, realApplyDeps())
}

func applyWith(ctx context.Context, configPath, planPath, root string, images compose.Images, deps applyDeps) error {
	c, err := config.Read(configPath)
	if err != nil {
		return err
	}
	plan, err := readPlanFile(planPath)
	if err != nil {
		return err
	}
	if err := freshPlan(ctx, configPath, root, c, plan, deps.run); err != nil {
		return err
	}
	policy, err := networkpolicy.New(plan.Policy)
	if err != nil {
		return err
	}
	files, err := compose.Render(root, policy, images, compose.Hostname(c.Metadata.Name))
	if err != nil {
		return err
	}
	_, digest, found := strings.Cut(images.VaultwardenDigest(), "@")
	if !found {
		return errors.New("qualified Vaultwarden image has no digest")
	}
	_, resticDigest, found := strings.Cut(images.ResticDigest(), "@")
	if !found {
		return errors.New("qualified Restic image has no digest")
	}
	newRecord := deployment.Record{Name: c.Metadata.Name, ConfigDigest: plan.ConfigDigest,
		ImageDigest: digest, ResticDigest: resticDigest, Policy: plan.Policy, Phase: "pending"}
	if err := newRecord.Validate(); err != nil {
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
		if existing.Phase != "applied" || existing.Name != newRecord.Name ||
			existing.ConfigDigest != newRecord.ConfigDigest || existing.Policy != newRecord.Policy ||
			existing.ImageDigest != newRecord.ImageDigest || existing.ResticDigest != newRecord.ResticDigest {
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
		return compose.Start(ctx, root, compose.Runner(deps.run))
	}
	if !os.IsNotExist(readErr) {
		return readErr
	}
	restored, err := validateDataRoot(ctx, root, plan, deps.checkDB)
	if err != nil {
		return err
	}
	if err := deployment.Write(root, newRecord); err != nil {
		return err
	}
	if err := writeConfigFile(root, c, restored); err != nil {
		return err
	}
	created, err := networkpolicy.EnsureBridges(ctx, policy, networkpolicy.Command(deps.run))
	if err != nil {
		_ = networkpolicy.RemoveEmptyBridges(ctx, policy, created, networkpolicy.Command(deps.run))
		return err
	}
	if err := networkpolicy.Install(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		return fmt.Errorf("policy install incomplete; pending state retained for manual reconciliation: %w", err)
	}
	if err := writeComposeFiles(root, files, restored); err != nil {
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := deps.boot(ctx, root, c.Metadata.Name); err != nil {
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(root), deps.nft); err != nil {
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	if err := compose.Start(ctx, root, compose.Runner(deps.run)); err != nil {
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	newRecord.Phase = "applied"
	if err := deployment.Write(root, newRecord); err != nil {
		return rollbackApply(ctx, root, policy, created, err, deps)
	}
	return nil
}

func writeComposeFiles(root string, files compose.Files, restored bool) error {
	if restored {
		if err := replaceRestoredCaddy(root, files.Caddy); err != nil {
			return err
		}
	}
	for name, content := range map[string]string{
		compose.ComposeFile: files.Compose, compose.CaddyFile: files.Caddy,
		compose.EnrollmentFile: files.Enrollment,
	} {
		if restored && name == compose.CaddyFile {
			continue
		}
		path := filepath.Join(root, name)
		if err := writeOwnedFileMode(path, content, name == compose.CaddyFile); err != nil {
			return err
		}
	}
	return ensureServiceDataOwnership(root)
}

func rollbackApply(ctx context.Context, root string, policy networkpolicy.Policy, created []string, cause error, deps applyDeps) error {
	_, statErr := os.Lstat(filepath.Join(root, compose.ComposeFile))
	var stopErr error
	if os.IsNotExist(statErr) {
		stopErr = networkpolicy.BridgesEmpty(ctx, policy, networkpolicy.Command(deps.run))
	} else if statErr != nil {
		stopErr = statErr
	} else {
		stopErr = compose.Stop(ctx, root, compose.Runner(deps.run))
	}
	if stopErr != nil {
		return fmt.Errorf("%w; owned services may still run: %v", cause, stopErr)
	}
	rollbackErr := networkpolicy.Rollback(ctx, policy, deployment.PolicyDir(root), deps.nft,
		func(ctx context.Context) error {
			if statErr == nil {
				if err := servicesStopped(ctx, root, compose.Runner(deps.run)); err != nil {
					return err
				}
			}
			return networkpolicy.BridgesEmpty(ctx, policy, networkpolicy.Command(deps.run))
		})
	if rollbackErr != nil {
		return fmt.Errorf("%w; policy retained for reconciliation: %v", cause, rollbackErr)
	}
	if err := networkpolicy.RemoveEmptyBridges(ctx, policy, created, networkpolicy.Command(deps.run)); err != nil {
		return fmt.Errorf("%w; owned bridges retained: %v", cause, err)
	}
	return fmt.Errorf("%w; pending state blocks any retained boot unit until reconciliation", cause)
}

func nftCommand(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	return commandInput(ctx, input, args...)
}

func runPolicyRestore(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("policy-restore", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "deployment root")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" {
		return write(out, "usage: vaultops policy-restore --root DIR", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := policyRestoreWith(ctx, *root, realApplyDeps()); err != nil {
		return write(out, fmt.Sprintf("policy restore blocked: %s", err), 1)
	}
	return write(out, "Recorded owned network policy restored and verified.", 0)
}

func policyRestoreWith(ctx context.Context, root string, deps applyDeps) error {
	record, err := deployment.Read(root)
	if err != nil || record.Phase != "applied" {
		return errors.New("applied ownership record required")
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return err
	}
	if err := networkpolicy.VerifyBridges(ctx, policy, networkpolicy.Command(deps.run)); err != nil {
		return err
	}
	return networkpolicy.Restore(ctx, policy, deployment.PolicyDir(root), deps.nft)
}
