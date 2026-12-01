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
	SnapshotID              string     `json:"snapshotID"`
	KitPath                 string     `json:"kitPath"`
	CheckedAt               time.Time  `json:"checkedAt"`
	Retention               string     `json:"retention"`
	Remote                  string     `json:"remote,omitempty"`
	RestoreVerifiedAt       *time.Time `json:"restoreVerifiedAt,omitempty"`
	RestoreVerifyStatus     string     `json:"restoreVerifyStatus,omitempty"`
	RestoreVerifyDurationMS int64      `json:"restoreVerifyDurationMS,omitempty"`
	MeasuredRPOSeconds      int64      `json:"measuredRPOSeconds,omitempty"`
}

// BackupStatusDetail exposes observed backup and restore-verification evidence without overclaiming.
type BackupStatusDetail struct {
	SnapshotStatus        string
	SnapshotID            string
	KitPath               string
	CheckedAt             time.Time
	EndToEndRestore       string
	RestoreVerifiedAt     *time.Time
	LastRestoreDurationMS int64
	MeasuredRPOSeconds    int64
}

func recordBackup(root string, evidence backupEvidence) error {
	if prev, err := readBackupEvidence(root); err == nil {
		if evidence.RestoreVerifiedAt == nil && prev.RestoreVerifiedAt != nil {
			evidence.RestoreVerifiedAt = prev.RestoreVerifiedAt
			evidence.RestoreVerifyStatus = prev.RestoreVerifyStatus
			evidence.RestoreVerifyDurationMS = prev.RestoreVerifyDurationMS
			evidence.MeasuredRPOSeconds = prev.MeasuredRPOSeconds
		}
	}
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

func readBackupEvidence(root string) (backupEvidence, error) {
	var evidence backupEvidence
	data, err := privateRead(filepath.Join(deployment.StateDir(root), "backup.json"))
	if err != nil {
		return evidence, err
	}
	if err := json.Unmarshal(data, &evidence); err != nil {
		return evidence, err
	}
	return evidence, nil
}

const StatusVerifiedSnapshot = "verified encrypted snapshot; restore not verified"
const StatusVerifiedLocalRemote = "verified local+remote encrypted snapshot; restore not verified"

// Observe reports repository-integrity evidence only. It does not claim an
// end-to-end restore or application-level sync has been verified.
func Observe(root string) (string, error) {
	detail, err := ObserveDetail(root)
	return detail.SnapshotStatus, err
}

// ObserveDetail returns both snapshot integrity status and end-to-end restore verification status.
func ObserveDetail(root string) (BackupStatusDetail, error) {
	detail := BackupStatusDetail{SnapshotStatus: "unknown", EndToEndRestore: "unverified"}
	evidence, err := readBackupEvidence(root)
	if os.IsNotExist(err) {
		return detail, nil
	}
	if err != nil {
		return detail, err
	}
	if !snapshotIDPattern.MatchString(evidence.SnapshotID) || evidence.KitPath == "" || evidence.CheckedAt.IsZero() {
		return detail, errors.New("backup evidence is incomplete")
	}
	if _, err := os.Stat(evidence.KitPath); err != nil {
		return detail, err
	}
	detail.SnapshotID = evidence.SnapshotID
	detail.KitPath = evidence.KitPath
	detail.CheckedAt = evidence.CheckedAt
	detail.RestoreVerifiedAt = evidence.RestoreVerifiedAt
	detail.LastRestoreDurationMS = evidence.RestoreVerifyDurationMS
	detail.MeasuredRPOSeconds = evidence.MeasuredRPOSeconds
	detail.EndToEndRestore = resolveRestoreVerifyState(evidence, time.Now().UTC())

	if time.Since(evidence.CheckedAt) > 2*time.Hour || evidence.CheckedAt.After(time.Now().Add(time.Minute)) {
		detail.SnapshotStatus = "stale verified snapshot; restore not verified"
		return detail, nil
	}
	if evidence.Retention == "failed" {
		detail.SnapshotStatus = "verified snapshot; retention failed"
		return detail, nil
	}
	if evidence.Retention != "succeeded" {
		detail.SnapshotStatus = "verified snapshot; retention pending"
		return detail, nil
	}
	if evidence.Remote == "failed" {
		detail.SnapshotStatus = "verified local snapshot; remote sync failed"
		return detail, nil
	}
	if evidence.Remote == "pending" {
		detail.SnapshotStatus = "verified local snapshot; remote sync pending"
		return detail, nil
	}
	if evidence.Remote == "succeeded" {
		detail.SnapshotStatus = StatusVerifiedLocalRemote
		return detail, nil
	}
	detail.SnapshotStatus = StatusVerifiedSnapshot
	return detail, nil
}

func resolveRestoreVerifyState(e backupEvidence, now time.Time) string {
	switch e.RestoreVerifyStatus {
	case "failed":
		return "failed"
	case "verified":
		if e.RestoreVerifiedAt == nil || e.RestoreVerifiedAt.After(now.Add(time.Minute)) {
			return "unverified"
		}
		if now.Sub(*e.RestoreVerifiedAt) > 8*24*time.Hour {
			return "stale"
		}
		return "verified"
	default:
		return "unverified"
	}
}

func recordRestoreVerification(root string, verifiedAt time.Time, status string, durationMS, rpoSec int64) error {
	ev, err := readBackupEvidence(root)
	if err != nil {
		return err
	}
	t := verifiedAt.UTC()
	ev.RestoreVerifiedAt = &t
	ev.RestoreVerifyStatus = status
	ev.RestoreVerifyDurationMS = durationMS
	ev.MeasuredRPOSeconds = rpoSec
	return recordBackup(root, ev)
}
