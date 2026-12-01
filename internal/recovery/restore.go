package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"vaultops.local/foundation/internal/config"
)

type DatabaseChecker func(context.Context, string) error

func CheckSQLite(ctx context.Context, path string) error {
	output, err := exec.CommandContext(ctx, "sqlite3", "-readonly", path, "PRAGMA integrity_check;").Output()
	if err != nil || strings.TrimSpace(string(output)) != "ok" {
		return errors.New("SQLite integrity check failed")
	}
	return nil
}

type RestoreOptions struct {
	KitPath, Stage, Repository string
	RemoteCredentialsFile      string
	RemotePasswordFile         string
	Restic                     Restic
	RemoteRestic               RemoteRestic
	CheckDatabase              DatabaseChecker
}

func Restore(ctx context.Context, opts RestoreOptions) (err error) {
	if !filepath.IsAbs(opts.Stage) || !filepath.IsAbs(opts.KitPath) ||
		filepath.Clean(opts.Stage) != opts.Stage || filepath.Clean(opts.KitPath) != opts.KitPath ||
		opts.Stage == "/" || inside(opts.KitPath, opts.Stage) {
		return errors.New("restore paths must be separate canonical absolute paths")
	}
	meta, m, err := readKit(opts.KitPath)
	if err != nil {
		return err
	}
	repo := opts.Repository
	if repo == "" {
		repo = meta.Repository
	}
	isRemote := strings.HasPrefix(repo, "s3:")
	if !isRemote && (!filepath.IsAbs(repo) || filepath.Clean(repo) != repo) {
		return errors.New("repository must be a canonical absolute local path or s3: URL")
	}
	if err := os.MkdirAll(filepath.Dir(opts.Stage), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(opts.Stage, 0700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(opts.Stage)
		}
	}()
	password := filepath.Join(opts.KitPath, "restic-password")
	restored := filepath.Join(opts.Stage, ".restored")
	if err = os.Mkdir(restored, 0700); err != nil {
		return err
	}
	if isRemote {
		pw := opts.RemotePasswordFile
		if pw == "" {
			pw = password
		}
		if err = validatePrivateFile(opts.RemoteCredentialsFile); err != nil {
			return err
		}
		rr := opts.RemoteRestic
		if rr == nil {
			rr = CommandRemoteRestic{ImageDigest: meta.ResticDigest}
		}
		if err = rr.CheckRemote(ctx, repo, pw, opts.RemoteCredentialsFile); err != nil {
			return err
		}
		if err = rr.RestoreRemote(ctx, repo, pw, opts.RemoteCredentialsFile, meta.SnapshotID, restored); err != nil {
			return err
		}
	} else {
		restic := opts.Restic
		if restic == nil {
			restic = CommandRestic{ImageDigest: meta.ResticDigest}
		}
		if err = restic.Check(ctx, repo, password); err != nil {
			return err
		}
		if err = restic.Restore(ctx, repo, password, meta.SnapshotID, restored); err != nil {
			return err
		}
	}
	point, findErr := findPoint(restored, meta.ManifestSHA256)
	if findErr != nil {
		return findErr
	}
	payload := filepath.Join(point, "payload")
	if err = verifyManifest(ctx, payload, m); err != nil {
		return err
	}
	c, readErr := config.Read(filepath.Join(payload, "config.json"))
	if readErr != nil || c.Metadata.Name != meta.Name {
		return errors.New("restored configuration is invalid")
	}
	engine := c.DatabaseEngine()
	checker := opts.CheckDatabase
	if checker == nil {
		if engine == "postgres" {
			checker = CheckPostgresDump(meta.PostgresDigest)
		} else {
			checker = CheckSQLite
		}
	}
	dbTarget := filepath.Join(payload, "data", "db.sqlite3")
	if engine == "postgres" {
		dbTarget = filepath.Join(payload, "db", "vaultwarden.dump")
	}
	if err = checker(ctx, dbTarget); err != nil {
		return err
	}
	if err = stageRestoredPayload(ctx, opts.Stage, payload, engine); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(opts.Stage, "restore-manifest.json"), m); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(opts.Stage, "recovery.json"), meta); err != nil {
		return err
	}
	if err = os.RemoveAll(restored); err != nil {
		return err
	}
	return VerifyPromoted(ctx, opts.Stage, opts.CheckDatabase)
}

func stageRestoredPayload(ctx context.Context, stage, payload, engine string) error {
	dirs := []string{"data", "caddy-data"}
	if engine == "postgres" {
		dirs = append(dirs, "db", "secrets")
	}
	for _, dir := range dirs {
		if err := os.Mkdir(filepath.Join(stage, dir), 0700); err != nil {
			return err
		}
		if err := copyTree(ctx, filepath.Join(payload, dir), filepath.Join(stage, dir)); err != nil {
			return err
		}
	}
	for _, name := range []string{"config.json", "Caddyfile"} {
		if err := copyFile(ctx, filepath.Join(payload, name), filepath.Join(stage, name)); err != nil {
			return err
		}
	}
	return nil
}

func readKit(path string) (kit, manifest, error) {
	var meta kit
	var m manifest
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&os.ModeSymlink != 0 {
		return meta, m, errors.New("recovery kit must be a private directory")
	}
	for _, file := range []struct {
		name   string
		target any
	}{{"kit.json", &meta}, {"manifest.json", &m}} {
		data, err := privateRead(filepath.Join(path, file.name))
		if err != nil {
			return meta, m, err
		}
		if file.name == "manifest.json" {
			hash := sha256.Sum256(data)
			if hex.EncodeToString(hash[:]) != meta.ManifestSHA256 {
				return meta, m, errors.New("recovery kit manifest digest differs")
			}
		}
		decoder := json.NewDecoder(strings.NewReader(string(data)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(file.target); err != nil {
			return meta, m, errors.New("recovery kit metadata is invalid")
		}
		if _, err := decoder.Token(); err != io.EOF {
			return meta, m, errors.New("recovery kit metadata has trailing content")
		}
	}
	if meta.Version != 1 || !snapshotIDPattern.MatchString(meta.SnapshotID) || !imageDigestPattern.MatchString(meta.ResticDigest) ||
		meta.Name == "" || meta.Name != m.Name || meta.Image != m.Image || m.Version != 1 {
		return meta, m, errors.New("recovery kit identity is invalid")
	}
	passwordInfo, err := os.Lstat(filepath.Join(path, "restic-password"))
	if err != nil || !passwordInfo.Mode().IsRegular() || passwordInfo.Mode().Perm()&0077 != 0 {
		return meta, m, errors.New("recovery kit password file is unsafe")
	}
	return meta, m, nil
}

func privateRead(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
		return nil, errors.New("recovery metadata file is unsafe")
	}
	return io.ReadAll(file)
}

func findPoint(root, digest string) (string, error) {
	var found string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Name() != "manifest.json" {
			return nil
		}
		data, err := privateRead(path)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(data)
		if hex.EncodeToString(hash[:]) != digest {
			return nil
		}
		if found != "" {
			return errors.New("snapshot contains multiple matching recovery points")
		}
		found = filepath.Dir(path)
		return nil
	})
	if err != nil {
		return "", err
	}
	if found == "" {
		return "", errors.New("snapshot does not contain the expected recovery point")
	}
	return found, nil
}
