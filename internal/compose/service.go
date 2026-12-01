package compose

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// Start starts only the core vault, proxy, and optional DB services.
// The remote tunnel connector is never started here; access controls start it.
func Start(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	services := []string{VaultService, ProxyService}
	if hasService(root, OriginService) {
		services = append(services, OriginService)
	}
	if hasService(root, DBService) {
		services = append([]string{DBService}, services...)
	}
	args := append([]string{"docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "up", "-d"}, services...)
	if _, err := run(ctx, args...); err != nil {
		return fmt.Errorf("start owned Compose services: %w", err)
	}
	return nil
}

// Stop stops all owned services without removing containers, volumes, networks, or data.
func Stop(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	services := []string{ProxyService, VaultService}
	if hasService(root, OriginService) {
		services = append([]string{OriginService}, services...)
	}
	if hasService(root, TunnelService) {
		services = append([]string{TunnelService}, services...)
	}
	if hasService(root, DBService) {
		services = append(services, DBService)
	}
	args := append([]string{"docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "stop"}, services...)
	if _, err := run(ctx, args...); err != nil {
		return fmt.Errorf("stop owned Compose services: %w", err)
	}
	return nil
}

func StartTunnel(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "up", "-d", TunnelService); err != nil {
		return fmt.Errorf("start remote tunnel connector: %w", err)
	}
	return nil
}

func StopTunnel(ctx context.Context, root string, run Runner) error {
	if err := validRoot(root); err != nil {
		return err
	}
	if !hasService(root, TunnelService) {
		return nil
	}
	if _, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "stop", "-t", "5", TunnelService); err != nil {
		return fmt.Errorf("stop remote tunnel connector: %w", err)
	}
	return nil
}

func TunnelRunning(ctx context.Context, root string, run Runner) (bool, error) {
	if err := validRoot(root); err != nil {
		return false, err
	}
	if !hasService(root, TunnelService) {
		return false, nil
	}
	output, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "ps", "-a", "--format", "json")
	if err != nil {
		return false, err
	}
	services, err := parseServices(output)
	if err != nil {
		return false, err
	}
	for _, s := range services {
		if s.Name == TunnelService {
			return s.State == "running", nil
		}
	}
	return false, nil
}

func hasService(root, service string) bool {
	data, err := os.ReadFile(filepath.Join(root, ComposeFile))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "\n  "+service+":\n")
}
