package management

import (
	"context"
	"errors"
	"fmt"
	"time"

	"vaultops.local/foundation/internal/recovery"
)

// BackupStatusReport describes recorded backup and isolated restore verification status.
type BackupStatusReport struct {
	SnapshotStatus        string     `json:"snapshotStatus"`
	SnapshotID            string     `json:"snapshotID,omitempty"`
	KitPath               string     `json:"kitPath,omitempty"`
	CheckedAt             *time.Time `json:"checkedAt,omitempty"`
	EndToEndRestore       string     `json:"endToEndRestore"`
	RestoreVerifiedAt     *time.Time `json:"restoreVerifiedAt,omitempty"`
	LastRestoreDurationMS int64      `json:"lastRestoreDurationMS,omitempty"`
	MeasuredRPOSeconds    int64      `json:"measuredRPOSeconds,omitempty"`
}

// BackupRequest specifies inputs for creating an encrypted Restic snapshot and recovery kit.
type BackupRequest struct {
	Repository           string `json:"repository"`
	PasswordFile         string `json:"passwordFile"`
	KitParent            string `json:"kitParent"`
	PauseSeconds         int    `json:"pauseSeconds,omitempty"`
	RemoteTimeoutSeconds int    `json:"remoteTimeoutSeconds,omitempty"`
}

// RestoreVerifyRequest specifies inputs for an isolated restore verification drill.
type RestoreVerifyRequest struct {
	KitPath            string `json:"kitPath,omitempty"`
	Repository         string `json:"repository,omitempty"`
	CredentialsFile    string `json:"credentialsFile,omitempty"`
	RemotePasswordFile string `json:"remotePasswordFile,omitempty"`
}

// BackupStatus returns recorded backup and restore verification evidence.
func (s *Service) BackupStatus() (BackupStatusReport, error) {
	d, err := s.observeBackupDetail()
	rep := BackupStatusReport{
		SnapshotStatus:        d.SnapshotStatus,
		SnapshotID:            d.SnapshotID,
		KitPath:               d.KitPath,
		EndToEndRestore:       d.EndToEndRestore,
		RestoreVerifiedAt:     d.RestoreVerifiedAt,
		LastRestoreDurationMS: d.LastRestoreDurationMS,
		MeasuredRPOSeconds:    d.MeasuredRPOSeconds,
	}
	if !d.CheckedAt.IsZero() {
		t := d.CheckedAt
		rep.CheckedAt = &t
	}
	return rep, err
}

// RunBackup creates a consistent encrypted Restic snapshot and offline recovery kit.
func (s *Service) RunBackup(ctx context.Context, req BackupRequest, actor string) (recovery.BackupResult, error) {
	if req.Repository == "" || req.PasswordFile == "" || req.KitParent == "" {
		return recovery.BackupResult{}, errors.New("repository, passwordFile, and kitParent are required")
	}
	pause := req.PauseSeconds
	if pause == 0 {
		pause = 120
	}
	if pause < 1 || pause > 600 {
		return recovery.BackupResult{}, errors.New("pauseSeconds must be between 1 and 600")
	}
	remoteTimeout := req.RemoteTimeoutSeconds
	if remoteTimeout == 0 {
		remoteTimeout = 300
	}
	if remoteTimeout < 1 || remoteTimeout > 1800 {
		return recovery.BackupResult{}, errors.New("remoteTimeoutSeconds must be between 1 and 1800")
	}
	res, err := s.Deps.BackupRun(ctx, recovery.BackupOptions{
		Root:          s.Root,
		ConfigPath:    s.effectiveConfigPath(),
		Repository:    req.Repository,
		PasswordFile:  req.PasswordFile,
		KitParent:     req.KitParent,
		PauseLimit:    time.Duration(pause) * time.Second,
		RemoteTimeout: time.Duration(remoteTimeout) * time.Second,
		NFT:           s.Deps.NFT,
	})
	if err != nil {
		s.appendActorAudit(actor, "", "backup", "failed", "", err.Error())
		return recovery.BackupResult{}, fmt.Errorf("backup failed: %w", err)
	}
	s.appendActorAudit(actor, res.SnapshotID, "backup", "succeeded", res.RemoteStatus, res.KitPath)
	return res, nil
}

// RunRestoreVerify executes an isolated end-to-end restore verification drill.
func (s *Service) RunRestoreVerify(ctx context.Context, req RestoreVerifyRequest, actor string) (recovery.VerifyRestoreResult, error) {
	if s.Root == "" && req.KitPath == "" {
		return recovery.VerifyRestoreResult{}, errors.New("deployment root or kitPath is required")
	}
	res, err := s.Deps.RestoreVerify(ctx, recovery.VerifyRestoreOptions{
		Root:                  s.Root,
		KitPath:               req.KitPath,
		Repository:            req.Repository,
		RemoteCredentialsFile: req.CredentialsFile,
		RemotePasswordFile:    req.RemotePasswordFile,
	})
	if err != nil {
		s.appendActorAudit(actor, "", "restore-verify", "failed", "", err.Error())
		return recovery.VerifyRestoreResult{}, fmt.Errorf("restore verification failed: %w", err)
	}
	s.appendActorAudit(actor, res.SnapshotID, "restore-verify", "succeeded", res.DatabaseEngine, "")
	return res, nil
}

// InspectKit validates and summarizes an offline recovery kit.
func (s *Service) InspectKit(kitPath string) (recovery.KitSummary, error) {
	if kitPath == "" {
		return recovery.KitSummary{}, errors.New("kitPath is required")
	}
	return recovery.InspectKit(kitPath)
}
