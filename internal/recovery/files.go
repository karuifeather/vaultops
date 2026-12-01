package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type fileHash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Version        int        `json:"version"`
	Name           string     `json:"name"`
	Image          string     `json:"image"`
	DatabaseEngine string     `json:"databaseEngine,omitempty"`
	Files          []fileHash `json:"files"`
}

func copyTree(ctx context.Context, source, target string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("source contains a symlink")
		}
		dest := filepath.Join(target, rel)
		if info.IsDir() {
			if rel == "." {
				return nil
			}
			return os.Mkdir(dest, 0700)
		}
		if !info.Mode().IsRegular() {
			return errors.New("source contains a special file")
		}
		return copyFile(ctx, path, dest)
	})
}

func copyFile(ctx context.Context, source, target string) (err error) {
	fd, err := syscall.Open(source, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(fd), source)
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("source must be a regular file")
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
	}()
	buffer := make([]byte, 128*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := in.Read(buffer)
		if n > 0 {
			if _, err := out.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	return out.Sync()
}

func makeManifest(ctx context.Context, root, name, image string) (manifest, error) {
	return makeManifestWithEngine(ctx, root, name, image, "sqlite")
}

func makeManifestWithEngine(ctx context.Context, root, name, image, engine string) (manifest, error) {
	if engine == "" {
		engine = "sqlite"
	}
	m := manifest{Version: 1, Name: name, Image: image}
	if engine != "sqlite" {
		m.DatabaseEngine = engine
	}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("recovery point contains a non-regular file")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		hash, err := hashFile(path)
		if err != nil {
			return err
		}
		m.Files = append(m.Files, fileHash{Path: filepath.ToSlash(rel), SHA256: hash})
		return nil
	})
	if err != nil {
		return manifest{}, err
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	required := map[string]bool{
		"config.json": false, "Caddyfile": false,
		"caddy-data/caddy/pki/authorities/local/root.crt": false,
		"caddy-data/caddy/pki/authorities/local/root.key": false,
	}
	if engine == "postgres" {
		required["db/vaultwarden.dump"] = false
		required["secrets/db-password"] = false
	} else {
		required["data/db.sqlite3"] = false
	}
	for _, file := range m.Files {
		if _, ok := required[file.Path]; ok {
			required[file.Path] = true
		}
	}
	for path, found := range required {
		if !found {
			return manifest{}, fmt.Errorf("recovery point missing %s", path)
		}
	}
	return m, nil
}

func hashFile(path string) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("recovery file must be regular")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func verifyManifest(ctx context.Context, root string, expected manifest) error {
	if expected.Version != 1 || expected.Name == "" || expected.Image == "" || len(expected.Files) < 5 {
		return errors.New("invalid recovery manifest")
	}
	actual, err := makeManifestWithEngine(ctx, root, expected.Name, expected.Image, expected.DatabaseEngine)
	if err != nil {
		return err
	}
	if len(actual.Files) != len(expected.Files) {
		return errors.New("recovery point file count differs")
	}
	for i, file := range actual.Files {
		if !safeRelative(expected.Files[i].Path) || file != expected.Files[i] {
			return fmt.Errorf("recovery point integrity mismatch at %s", file.Path)
		}
	}
	return nil
}

func safeRelative(path string) bool {
	return path != "" && path != "." && !strings.HasPrefix(path, "/") &&
		filepath.ToSlash(filepath.Clean(filepath.FromSlash(path))) == path &&
		path != ".." && !strings.HasPrefix(path, "../")
}
