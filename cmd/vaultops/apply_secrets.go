package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/remote/cloudflare"
)

func prepareDeploymentSecrets(root string, c config.Config, policy networkpolicy.Policy, restored bool) error {
	if c.DatabaseEngine() != "postgres" && !c.HasRemoteProvider() {
		return nil
	}
	if err := ensureSharedDir(filepath.Join(root, "secrets")); err != nil {
		return err
	}
	if c.DatabaseEngine() == "postgres" {
		if err := preparePostgresSecrets(root, c, policy, restored); err != nil {
			return err
		}
	}
	if c.HasRemoteProvider() {
		if err := prepareCloudflareSecrets(root, c, policy); err != nil {
			return err
		}
	}
	return nil
}

func preparePostgresSecrets(root string, c config.Config, policy networkpolicy.Policy, restored bool) error {
	pgDir := filepath.Join(root, "postgres")
	if err := os.Mkdir(pgDir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := chownServiceTree(pgDir, os.Geteuid() == 0); err != nil {
		return err
	}
	pwPath := filepath.Join(root, "secrets", "db-password")
	var pw string
	switch {
	case restored:
		raw, err := readOwnedFile(pwPath, true)
		if err != nil {
			return fmt.Errorf("restored database password is missing or unsafe: %w", err)
		}
		pw = strings.TrimSpace(string(raw))
		if pw == "" {
			return errors.New("restored database password is empty")
		}
		if err := writeOrReplaceGroupFile(pwPath, pw+"\n"); err != nil {
			return err
		}
	case c.Database != nil && c.Database.PasswordFile != "":
		raw, err := readExternalSecret(c.Database.PasswordFile)
		if err != nil {
			return err
		}
		pw = strings.TrimSpace(string(raw))
		if pw == "" {
			return errors.New("database.passwordFile is empty")
		}
		if err := writeOrReplaceGroupFile(pwPath, pw+"\n"); err != nil {
			return err
		}
	default:
		if existing, err := readOwnedFile(pwPath, true); err == nil {
			pw = strings.TrimSpace(string(existing))
		}
		if pw == "" {
			buf := make([]byte, 24)
			if _, err := rand.Read(buf); err != nil {
				return err
			}
			pw = hex.EncodeToString(buf)
			if err := writeOrReplaceGroupFile(pwPath, pw+"\n"); err != nil {
				return err
			}
		}
	}
	dbURL := fmt.Sprintf("postgresql://vaultwarden:%s@%s:%d/vaultwarden",
		url.QueryEscape(pw), policy.DBApp, networkpolicy.DBPort)
	return writeOrReplaceGroupFile(filepath.Join(root, "secrets", "db.env"), "DATABASE_URL="+dbURL+"\n")
}

func prepareCloudflareSecrets(root string, c config.Config, policy networkpolicy.Policy) error {
	cfDir := filepath.Join(root, "cloudflared")
	if err := ensureSharedDir(cfDir); err != nil {
		return err
	}
	r := c.Networking.Remote
	if r.CredentialsFile != "" {
		raw, err := readExternalSecret(r.CredentialsFile)
		if err != nil {
			return err
		}
		if err := writeOrReplaceGroupFile(filepath.Join(root, "secrets", "cf-credentials.json"), string(raw)); err != nil {
			return err
		}
		cfgText, err := cloudflare.RenderConfig(r.TunnelID, c.EffectiveHostname(), policy.RemoteGateway, networkpolicy.RemoteOriginPort)
		if err != nil {
			return err
		}
		return writeOrReplaceGroupFile(filepath.Join(cfDir, "config.yml"), cfgText)
	}
	raw, err := readExternalSecret(r.TokenFile)
	if err != nil {
		return err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return errors.New("remote tokenFile is empty")
	}
	return writeOrReplaceGroupFile(filepath.Join(root, "secrets", "tunnel.env"), "TUNNEL_TOKEN="+tok+"\n")
}

func restorePostgresIfNeeded(ctx context.Context, root string, c config.Config, deps applyDeps) error {
	if c.DatabaseEngine() != "postgres" {
		return nil
	}
	dumpPath := filepath.Join(root, "db", "vaultwarden.dump")
	if _, err := os.Lstat(dumpPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := deps.run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "up", "-d", "--wait", compose.DBService); err != nil {
		return fmt.Errorf("cannot start PostgreSQL for restore: %w", err)
	}
	dumpData, err := readOwnedFile(dumpPath, false)
	if err != nil {
		return err
	}
	if _, err := deps.nft(ctx, dumpData, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, compose.ComposeFile), "exec", "-T", compose.DBService,
		"pg_restore", "-U", "vaultwarden", "-d", "vaultwarden", "--clean", "--if-exists", "--no-owner"); err != nil {
		return fmt.Errorf("PostgreSQL dump restore failed: %w", err)
	}
	return os.Remove(dumpPath)
}

func ensureSharedDir(path string) error {
	if err := os.Mkdir(path, 0710); err != nil && !os.IsExist(err) {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 0, compose.ServiceGID); err != nil {
			return err
		}
	}
	return os.Chmod(path, 0710)
}

func writeOrReplaceGroupFile(path, content string) error {
	err := writeOwnedFileMode(path, content, true)
	if errors.Is(err, os.ErrExist) {
		return replaceOwnedFile(path, content, "secret file is unsafe", true)
	}
	return err
}

func readExternalSecret(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("secret file %s unreadable: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
		return nil, fmt.Errorf("secret file %s must be a private (0600) regular file", path)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("secret file %s has wrong owner", path)
	}
	return io.ReadAll(f)
}
