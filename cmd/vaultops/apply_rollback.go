package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

func writeComposeFiles(root string, files compose.Files, restored bool) error {
	if restored {
		if err := replaceRestoredCaddy(root, files.Caddy); err != nil {
			return err
		}
	}
	for name, content := range map[string]string{
		compose.ComposeFile: files.Compose, compose.CaddyFile: files.Caddy,
		compose.OriginCaddyFile: files.OriginCaddy, compose.EnrollmentFile: files.Enrollment,
	} {
		if content == "" || (restored && name == compose.CaddyFile) {
			continue
		}
		path := filepath.Join(root, name)
		allowGroup := name == compose.CaddyFile || name == compose.OriginCaddyFile
		if err := writeOwnedFileMode(path, content, allowGroup); err != nil {
			if restored && os.IsExist(err) {
				if repErr := replaceOwnedFile(path, content, "restored file is unsafe", allowGroup); repErr != nil {
					return repErr
				}
				continue
			}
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
