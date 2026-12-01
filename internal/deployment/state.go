// Package deployment stores the local ownership record used by lifecycle operations.
package deployment

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"vaultops.local/foundation/internal/networkpolicy"
)

const recordFile = "deployment.json"

type Record struct {
	Name              string             `json:"name"`
	ConfigDigest      [32]byte           `json:"configDigest"`
	ImageDigest       string             `json:"imageDigest"`
	ResticDigest      string             `json:"resticDigest"`
	DatabaseEngine    string             `json:"databaseEngine,omitempty"`
	PostgresDigest    string             `json:"postgresDigest,omitempty"`
	CloudflaredDigest string             `json:"cloudflaredDigest,omitempty"`
	Policy            networkpolicy.Spec `json:"policy"`
	Phase             string             `json:"phase"`
}

var imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func (r Record) Validate() error {
	if r.Phase != "pending" && r.Phase != "applied" {
		return errors.New("deployment phase is invalid")
	}
	if r.Name != r.Policy.Name {
		return errors.New("deployment identity does not match policy")
	}
	if !imageDigest.MatchString(r.ImageDigest) || !imageDigest.MatchString(r.ResticDigest) {
		return errors.New("deployment image digest is invalid")
	}
	switch r.DatabaseEngine {
	case "", "sqlite":
	case "postgres":
		if !imageDigest.MatchString(r.PostgresDigest) {
			return errors.New("deployment postgres digest is invalid")
		}
	default:
		return errors.New("deployment database engine is invalid")
	}
	if r.Policy.HasRemote && !imageDigest.MatchString(r.CloudflaredDigest) {
		return errors.New("deployment cloudflared digest is invalid")
	}
	_, err := networkpolicy.New(r.Policy)
	return err
}

func StateDir(root string) string   { return filepath.Join(root, "state") }
func PolicyDir(root string) string  { return filepath.Join(StateDir(root), "policy") }
func RecordPath(root string) string { return filepath.Join(StateDir(root), recordFile) }

// PrepareRoot accepts only an absolute, owned, private root and state tree.
func PrepareRoot(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return errors.New("deployment root must be a canonical absolute directory")
	}
	if err := os.MkdirAll(filepath.Dir(root), 0700); err != nil {
		return err
	}
	for _, path := range []string{root, StateDir(root), PolicyDir(root)} {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if err := privateDir(path); err != nil {
			return err
		}
	}
	return nil
}

func privateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("deployment directory must be owned and mode 0700")
	}
	return nil
}

// Write records a pending or applied operation atomically.
func Write(root string, r Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := PrepareRoot(root); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(StateDir(root), ".deployment-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), RecordPath(root)); err != nil {
		return err
	}
	dir, err := os.Open(StateDir(root))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Read refuses links, loose permissions and malformed ownership records.
func Read(root string) (Record, error) {
	var r Record
	for _, path := range []string{root, StateDir(root), PolicyDir(root)} {
		if err := privateDir(path); err != nil {
			return r, err
		}
	}
	file, err := os.OpenFile(RecordPath(root), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return r, errors.New("deployment ownership record is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return r, errors.New("deployment ownership record has wrong owner")
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil {
		return r, errors.New("deployment ownership record is invalid")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return r, errors.New("deployment ownership record has trailing data")
	}
	return r, r.Validate()
}

func Digest(data []byte) [32]byte { return sha256.Sum256(data) }
