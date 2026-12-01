package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
)

type Service interface {
	Stop(context.Context, string, string) error
	Start(context.Context, string, string) error
}

type ComposeService struct {
	Run func(context.Context, ...string) error
}

func (c ComposeService) Stop(ctx context.Context, root, name string) error {
	args := []string{"compose", "--project-directory", root,
		"-f", filepath.Join(root, "compose.yaml"), "-p", name, "stop", "-t", "10", "proxy", "vault"}
	if c.Run != nil {
		return c.Run(ctx, args...)
	}
	return exec.CommandContext(ctx, "docker", args...).Run()
}

func (c ComposeService) Start(ctx context.Context, root, name string) error {
	args := []string{"compose", "--project-directory", root,
		"-f", filepath.Join(root, "compose.yaml"), "-p", name, "start", "vault", "proxy"}
	if c.Run != nil {
		return c.Run(ctx, args...)
	}
	return exec.CommandContext(ctx, "docker", args...).Run()
}

type BackupOptions struct {
	Root, ConfigPath, Repository, PasswordFile, KitParent string
	PauseLimit                                            time.Duration
	Service                                               Service
	Restic                                                Restic
	CheckDatabase                                         DatabaseChecker
}

type BackupResult struct{ SnapshotID, KitPath string }

type kit struct {
	Version        int       `json:"version"`
	Name           string    `json:"name"`
	Image          string    `json:"image"`
	ResticDigest   string    `json:"resticDigest"`
	SnapshotID     string    `json:"snapshotID"`
	Repository     string    `json:"repository"`
	ManifestSHA256 string    `json:"manifestSHA256"`
	CreatedAt      time.Time `json:"createdAt"`
}

func Backup(ctx context.Context, opts BackupOptions) (result BackupResult, err error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return result, fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return result, errors.New("deployment is not applied")
	}
	unlock, err := deployment.AcquireLock(opts.Root)
	if err != nil {
		return result, err
	}
	defer unlock()
	if opts.PauseLimit <= 0 || opts.PauseLimit > 2*time.Minute {
		return result, errors.New("write pause limit must be within two minutes")
	}
	if err := validateBackupPaths(opts); err != nil {
		return result, err
	}
	c, err := config.Read(opts.ConfigPath)
	if err != nil {
		return result, err
	}
	digest, err := c.Digest()
	if err != nil || c.Metadata.Name != record.Name || digest != record.ConfigDigest {
		return result, errors.New("configuration differs from the applied deployment")
	}
	service := opts.Service
	if service == nil {
		service = ComposeService{}
	}
	restic := opts.Restic
	if restic == nil {
		restic = CommandRestic{ImageDigest: record.ResticDigest}
	}
	stage, err := os.MkdirTemp(deployment.StateDir(opts.Root), ".capture-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(stage)
	payload := filepath.Join(stage, "payload")
	if err := os.Mkdir(payload, 0700); err != nil {
		return result, err
	}
	if err := os.Mkdir(filepath.Join(payload, "data"), 0700); err != nil {
		return result, err
	}
	if err := os.Mkdir(filepath.Join(payload, "caddy-data"), 0700); err != nil {
		return result, err
	}
	if err := capture(ctx, opts, service, record.Name, payload); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	checker := opts.CheckDatabase
	if checker == nil {
		checker = CheckSQLite
	}
	if err := checker(ctx, filepath.Join(payload, "data", "db.sqlite3")); err != nil {
		return result, err
	}
	image := record.ImageDigest
	m, err := makeManifest(ctx, payload, record.Name, image)
	if err != nil {
		return result, err
	}
	if err := writeJSON(filepath.Join(stage, "manifest.json"), m); err != nil {
		return result, err
	}
	tag := "vaultops-" + record.Name
	id, err := restic.Backup(ctx, opts.Repository, opts.PasswordFile, stage, tag)
	if err != nil {
		return result, err
	}
	if !snapshotIDPattern.MatchString(id) {
		return result, errors.New("backup returned an invalid snapshot id")
	}
	if err := restic.Check(ctx, opts.Repository, opts.PasswordFile); err != nil {
		return result, err
	}
	kitPath, err := createKit(ctx, opts, m, id, record.ResticDigest)
	if err != nil {
		return result, err
	}
	result = BackupResult{SnapshotID: id, KitPath: kitPath}
	evidence := backupEvidence{SnapshotID: id, KitPath: kitPath, CheckedAt: time.Now().UTC(), Retention: "pending"}
	if err := recordBackup(opts.Root, evidence); err != nil {
		return result, err
	}
	if err := restic.Retain(ctx, opts.Repository, opts.PasswordFile, tag); err != nil {
		evidence.Retention = "failed"
		_ = recordBackup(opts.Root, evidence)
		return result, errors.New("backup verified but retention failed")
	}
	evidence.Retention = "succeeded"
	if err := recordBackup(opts.Root, evidence); err != nil {
		return result, err
	}
	return result, nil
}

func capture(ctx context.Context, opts BackupOptions, service Service, name, payload string) (err error) {
	pauseCtx, cancel := context.WithTimeout(ctx, opts.PauseLimit)
	defer cancel()
	defer func() {
		startCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if startErr := service.Start(startCtx, opts.Root, name); startErr != nil {
			err = errors.Join(err, errors.New("vault restart failed; operator action required"))
		}
	}()
	if err := service.Stop(pauseCtx, opts.Root, name); err != nil {
		return errors.New("could not pause vault writes")
	}
	if err := copyTree(pauseCtx, filepath.Join(opts.Root, "data"), filepath.Join(payload, "data")); err != nil {
		return err
	}
	if err := copyTree(pauseCtx, filepath.Join(opts.Root, "caddy-data"), filepath.Join(payload, "caddy-data")); err != nil {
		return err
	}
	if err := copyFile(pauseCtx, opts.ConfigPath, filepath.Join(payload, "config.json")); err != nil {
		return err
	}
	return copyFile(pauseCtx, filepath.Join(opts.Root, "Caddyfile"), filepath.Join(payload, "Caddyfile"))
}

func validateBackupPaths(opts BackupOptions) error {
	if !filepath.IsAbs(opts.Repository) || !filepath.IsAbs(opts.KitParent) || !filepath.IsAbs(opts.PasswordFile) ||
		filepath.Clean(opts.Repository) != opts.Repository || filepath.Clean(opts.KitParent) != opts.KitParent ||
		filepath.Clean(opts.PasswordFile) != opts.PasswordFile {
		return errors.New("repository, password file and kit parent must be canonical absolute paths")
	}
	for _, path := range []string{opts.Repository, opts.KitParent} {
		if inside(opts.Root, path) {
			return errors.New("repository and recovery kit must be outside deployment root")
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("repository and kit parent must be existing directories")
		}
	}
	if inside(opts.Root, opts.PasswordFile) {
		return errors.New("restic password file must be outside deployment root")
	}
	info, err := os.Lstat(opts.PasswordFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("restic password file must be a private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("restic password file must be owned by operator")
	}
	return nil
}

func inside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func createKit(ctx context.Context, opts BackupOptions, m manifest, id, resticDigest string) (string, error) {
	path := filepath.Join(opts.KitParent, m.Name+"-"+id)
	if err := os.Mkdir(path, 0700); err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(path)
		}
	}()
	if err := copyFile(ctx, opts.ConfigPath, filepath.Join(path, "config.json")); err != nil {
		return "", err
	}
	if err := copyFile(ctx, opts.PasswordFile, filepath.Join(path, "restic-password")); err != nil {
		return "", err
	}
	if err := writeJSON(filepath.Join(path, "manifest.json"), m); err != nil {
		return "", err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(path, "manifest.json"))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(manifestBytes)
	meta := kit{Version: 1, Name: m.Name, Image: m.Image, ResticDigest: resticDigest, SnapshotID: id,
		Repository: opts.Repository, ManifestSHA256: hex.EncodeToString(hash[:]), CreatedAt: time.Now().UTC()}
	if err := writeJSON(filepath.Join(path, "kit.json"), meta); err != nil {
		return "", err
	}
	ok = true
	return path, nil
}
