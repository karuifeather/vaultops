package recovery

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

type backupEvidence struct {
	SnapshotID string    `json:"snapshotID"`
	KitPath    string    `json:"kitPath"`
	CheckedAt  time.Time `json:"checkedAt"`
	Retention  string    `json:"retention"`
	Remote     string    `json:"remote,omitempty"`
}

func recordBackup(root string, evidence backupEvidence) error {
	path := filepath.Join(deployment.StateDir(root), "backup.json")
	temp, err := os.CreateTemp(deployment.StateDir(root), ".backup-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := temp.Chmod(0600); err != nil {
		return err
	}
	if err := json.NewEncoder(temp).Encode(evidence); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

const StatusVerifiedSnapshot = "verified encrypted snapshot; restore not verified"
const StatusVerifiedLocalRemote = "verified local+remote encrypted snapshot; restore not verified"

// Observe reports repository-integrity evidence only. It does not claim an
// end-to-end restore or application-level sync has been verified.
func Observe(root string) (string, error) {
	data, err := privateRead(filepath.Join(deployment.StateDir(root), "backup.json"))
	if os.IsNotExist(err) {
		return "unknown", nil
	}
	if err != nil {
		return "unknown", err
	}
	var evidence backupEvidence
	if err := json.Unmarshal(data, &evidence); err != nil {
		return "unknown", err
	}
	if !snapshotIDPattern.MatchString(evidence.SnapshotID) || evidence.KitPath == "" || evidence.CheckedAt.IsZero() {
		return "unknown", errors.New("backup evidence is incomplete")
	}
	if _, err := os.Stat(evidence.KitPath); err != nil {
		return "unknown", err
	}
	if time.Since(evidence.CheckedAt) > 2*time.Hour || evidence.CheckedAt.After(time.Now().Add(time.Minute)) {
		return "stale verified snapshot; restore not verified", nil
	}
	if evidence.Retention == "failed" {
		return "verified snapshot; retention failed", nil
	}
	if evidence.Retention != "succeeded" {
		return "verified snapshot; retention pending", nil
	}
	if evidence.Remote == "failed" {
		return "verified local snapshot; remote sync failed", nil
	}
	if evidence.Remote == "pending" {
		return "verified local snapshot; remote sync pending", nil
	}
	if evidence.Remote == "succeeded" {
		return StatusVerifiedLocalRemote, nil
	}
	return StatusVerifiedSnapshot, nil
}
