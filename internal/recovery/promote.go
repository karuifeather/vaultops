package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"vaultops.local/foundation/internal/config"
)

const PromotionConfirmation = "promote-restored-vault"

// VerifyPromoted checks a staged or promoted recovery root before apply may serve it.
func VerifyPromoted(ctx context.Context, root string, checker DatabaseChecker) error {
	var meta kit
	var m manifest
	for _, file := range []struct {
		name   string
		target any
	}{{"recovery.json", &meta}, {"restore-manifest.json", &m}} {
		data, err := privateRead(filepath.Join(root, file.name))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, file.target); err != nil {
			return err
		}
	}
	if meta.Version != 1 || meta.Name != m.Name || meta.Image != m.Image || !snapshotIDPattern.MatchString(meta.SnapshotID) || !imageDigestPattern.MatchString(meta.ResticDigest) {
		return errors.New("promoted recovery identity differs")
	}
	manifestBytes, err := privateRead(filepath.Join(root, "restore-manifest.json"))
	if err != nil {
		return err
	}
	hash := sha256.Sum256(manifestBytes)
	if hex.EncodeToString(hash[:]) != meta.ManifestSHA256 {
		return errors.New("promoted manifest digest differs")
	}
	for _, file := range m.Files {
		if !safeRelative(file.Path) {
			return errors.New("invalid recovery path")
		}
		actual, err := hashFile(filepath.Join(root, filepath.FromSlash(file.Path)))
		if err != nil || actual != file.SHA256 {
			return fmt.Errorf("restored file differs: %s", file.Path)
		}
	}
	c, err := config.Read(filepath.Join(root, "config.json"))
	if err != nil || c.Metadata.Name != meta.Name {
		return errors.New("promoted configuration is invalid")
	}
	engine := c.DatabaseEngine()
	dirs := []string{"data", "caddy-data"}
	if engine == "postgres" {
		dirs = append(dirs, "db", "secrets")
	}
	seen := make(map[string]bool)
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				return errors.New("restored data contains a non-regular file")
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			seen[filepath.ToSlash(rel)] = true
			return nil
		})
		if err != nil {
			return err
		}
	}
	seen["config.json"], seen["Caddyfile"] = true, true
	if len(seen) != len(m.Files) {
		return errors.New("restored data has unexpected files")
	}
	if checker == nil {
		if engine == "postgres" {
			checker = CheckPostgresDump(meta.PostgresDigest)
		} else {
			checker = CheckSQLite
		}
	}
	dbTarget := filepath.Join(root, "data", "db.sqlite3")
	if engine == "postgres" {
		dbTarget = filepath.Join(root, "db", "vaultwarden.dump")
	}
	return checker(ctx, dbTarget)
}

func Promote(ctx context.Context, stage, root, confirmation string, checker DatabaseChecker) error {
	if confirmation != PromotionConfirmation {
		return errors.New("explicit promotion confirmation is required")
	}
	if !filepath.IsAbs(stage) || !filepath.IsAbs(root) ||
		filepath.Clean(stage) != stage || filepath.Clean(root) != root ||
		stage == "/" || root == "/" || inside(stage, root) {
		return errors.New("promotion paths must be separate canonical absolute paths")
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		return errors.New("promotion target must not exist")
	}
	if err := VerifyPromoted(ctx, stage, checker); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(root), 0700); err != nil {
		return err
	}
	return os.Rename(stage, root)
}
