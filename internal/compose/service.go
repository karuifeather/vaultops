package compose

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

type Runner func(context.Context, ...string) ([]byte, error)

func CommandOutput(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, args[0], args[1:]...).Output()
}

func validRoot(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("deployment root must be a clean absolute path")
	}
	info, err := os.Lstat(filepath.Join(root, ComposeFile))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("Compose file must be a regular file")
	}
	return nil
}

// Start starts only this deployment's two services. The caller must verify
// policy ownership and boot ordering before calling it.
func Start(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "up", "-d", VaultService, ProxyService); err != nil {
		return fmt.Errorf("start owned Compose services: %w", err)
	}
	return nil
}

// Stop does not remove containers, volumes, networks or source data.
func Stop(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "stop", ProxyService, VaultService); err != nil {
		return fmt.Errorf("stop owned Compose services: %w", err)
	}
	return nil
}
