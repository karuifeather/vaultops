package recovery

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

type DumpFunc func(ctx context.Context, root, name, destPath string) error

// DumpComposePostgres streams a consistent custom-format pg_dump from the
// running db container after Vaultwarden and Caddy have been stopped.
func DumpComposePostgres(ctx context.Context, root, name, destPath string) error {
	tmp, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, "compose.yaml"), "-p", name,
		"exec", "-T", "db", "pg_dump", "-U", "vaultwarden", "-d", "vaultwarden", "-Fc")
	cmd.Stdout = tmp
	runErr := cmd.Run()
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if runErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(destPath)
		return errors.New("PostgreSQL consistent dump failed")
	}
	return nil
}

// CheckPostgresDump verifies a custom-format pg_dump archive using an isolated
// pinned PostgreSQL container with no network access.
func CheckPostgresDump(postgresDigest string) DatabaseChecker {
	return func(ctx context.Context, dumpPath string) error {
		if !imageDigestPattern.MatchString(postgresDigest) {
			return errors.New("qualified PostgreSQL image digest is required")
		}
		if !mountPathPattern.MatchString(dumpPath) {
			return errors.New("dump path contains unsupported characters")
		}
		cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none",
			"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"--pids-limit", "64",
			"--mount", "type=bind,src="+dumpPath+",dst=/dump/vaultwarden.dump,readonly",
			"postgres@"+postgresDigest, "pg_restore", "-l", "/dump/vaultwarden.dump")
		if err := cmd.Run(); err != nil {
			return errors.New("PostgreSQL dump integrity check failed")
		}
		return nil
	}
}
