package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type kit struct {
	Version          int       `json:"version"`
	Name             string    `json:"name"`
	Image            string    `json:"image"`
	ResticDigest     string    `json:"resticDigest"`
	DatabaseEngine   string    `json:"databaseEngine,omitempty"`
	PostgresDigest   string    `json:"postgresDigest,omitempty"`
	SnapshotID       string    `json:"snapshotID"`
	Repository       string    `json:"repository"`
	RemoteProvider   string    `json:"remoteProvider,omitempty"`
	RemoteRepository string    `json:"remoteRepository,omitempty"`
	ManifestSHA256   string    `json:"manifestSHA256"`
	CreatedAt        time.Time `json:"createdAt"`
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
	if opts.Remote != nil {
		if inside(opts.Root, opts.Remote.CredentialsFile) {
			return errors.New("remote backup credentials must be outside deployment root")
		}
		if err := validatePrivateFile(opts.Remote.CredentialsFile); err != nil {
			return err
		}
		if opts.Remote.PasswordFile != "" {
			if inside(opts.Root, opts.Remote.PasswordFile) {
				return errors.New("remote backup password file must be outside deployment root")
			}
			if err := validatePrivateFile(opts.Remote.PasswordFile); err != nil {
				return err
			}
		}
	}
	return nil
}

func inside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func createKit(ctx context.Context, opts BackupOptions, m manifest, id, resticDigest, engine, pgDigest, remoteRepo string) (string, error) {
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
	meta := kit{
		Version: 1, Name: m.Name, Image: m.Image, ResticDigest: resticDigest,
		SnapshotID: id, Repository: opts.Repository,
		ManifestSHA256: hex.EncodeToString(hash[:]), CreatedAt: time.Now().UTC(),
	}
	if engine == "postgres" {
		meta.DatabaseEngine = engine
		meta.PostgresDigest = pgDigest
	}
	if opts.Remote != nil && remoteRepo != "" {
		meta.RemoteProvider = opts.Remote.Provider
		meta.RemoteRepository = remoteRepo
	}
	if err := writeJSON(filepath.Join(path, "kit.json"), meta); err != nil {
		return "", err
	}
	ok = true
	return path, nil
}
