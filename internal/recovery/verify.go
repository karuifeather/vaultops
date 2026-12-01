package recovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/operations"
)

// KitSummary describes an independent recovery kit without requiring a live manager or original host.
type KitSummary struct {
	Version          int       `json:"version"`
	Name             string    `json:"name"`
	Image            string    `json:"image"`
	ResticDigest     string    `json:"resticDigest"`
	DatabaseEngine   string    `json:"databaseEngine"`
	PostgresDigest   string    `json:"postgresDigest,omitempty"`
	SnapshotID       string    `json:"snapshotID"`
	Repository       string    `json:"repository"`
	RemoteProvider   string    `json:"remoteProvider,omitempty"`
	RemoteRepository string    `json:"remoteRepository,omitempty"`
	FileCount        int       `json:"fileCount"`
	CreatedAt        time.Time `json:"createdAt"`
	AgeSeconds       int64     `json:"ageSeconds"`
}

// VerifyRestoreOptions configures an isolated end-to-end restore verification drill.
type VerifyRestoreOptions struct {
	Root                  string
	KitPath               string
	Repository            string
	RemoteCredentialsFile string
	RemotePasswordFile    string
	Restic                Restic
	RemoteRestic          RemoteRestic
	CheckDatabase         DatabaseChecker
	SandboxCheck          func(ctx context.Context, stage string) error
	Now                   func() time.Time
}

// VerifyRestoreResult reports observed RPO/RTO metrics from an isolated restore verification.
type VerifyRestoreResult struct {
	SnapshotID         string    `json:"snapshotID"`
	KitPath            string    `json:"kitPath"`
	DatabaseEngine     string    `json:"databaseEngine"`
	VerifiedAt         time.Time `json:"verifiedAt"`
	DurationMS         int64     `json:"durationMS"`
	SnapshotAgeSeconds int64     `json:"snapshotAgeSeconds"`
}

// InspectKit validates an offline recovery kit and returns its summary without touching host state.
func InspectKit(kitPath string) (KitSummary, error) {
	if !filepath.IsAbs(kitPath) || filepath.Clean(kitPath) != kitPath {
		return KitSummary{}, errors.New("recovery kit path must be a canonical absolute path")
	}
	meta, m, err := readKit(kitPath)
	if err != nil {
		return KitSummary{}, err
	}
	if _, err := config.Read(filepath.Join(kitPath, "config.json")); err != nil {
		return KitSummary{}, errors.New("recovery kit configuration is invalid")
	}
	engine := meta.DatabaseEngine
	if engine == "" {
		engine = "sqlite"
	}
	age := int64(time.Since(meta.CreatedAt).Seconds())
	if age < 0 {
		age = 0
	}
	return KitSummary{
		Version:          meta.Version,
		Name:             meta.Name,
		Image:            meta.Image,
		ResticDigest:     meta.ResticDigest,
		DatabaseEngine:   engine,
		PostgresDigest:   meta.PostgresDigest,
		SnapshotID:       meta.SnapshotID,
		Repository:       meta.Repository,
		RemoteProvider:   meta.RemoteProvider,
		RemoteRepository: meta.RemoteRepository,
		FileCount:        len(m.Files),
		CreatedAt:        meta.CreatedAt,
		AgeSeconds:       age,
	}, nil
}

// VerifyRestore executes an isolated restore check in a temporary directory (always cleaned up),
// records measured RPO/RTO metrics, and persists audit/event evidence when Root is provided.
func VerifyRestore(ctx context.Context, opts VerifyRestoreOptions) (VerifyRestoreResult, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	started := nowFn()
	kitPath := opts.KitPath
	if kitPath == "" && opts.Root != "" {
		ev, err := readBackupEvidence(opts.Root)
		if err != nil {
			return VerifyRestoreResult{}, fmt.Errorf("no recovery kit recorded for deployment: %w", err)
		}
		kitPath = ev.KitPath
	}
	if kitPath == "" {
		return VerifyRestoreResult{}, errors.New("recovery kit path is required")
	}
	summary, err := InspectKit(kitPath)
	if err != nil {
		return VerifyRestoreResult{}, err
	}
	var op operations.Operation
	var hasOp bool
	if opts.Root != "" {
		if _, err := deployment.Read(opts.Root); err != nil {
			return VerifyRestoreResult{}, err
		}
		if o, err := operations.Begin(opts.Root, "restore-verify", "stage"); err == nil {
			op = o
			hasOp = true
		}
	}
	tmpBase, err := os.MkdirTemp("", "vaultops-restore-verify-")
	if err != nil {
		finishVerifyOp(opts.Root, op, hasOp, "failed", err)
		return VerifyRestoreResult{}, err
	}
	defer os.RemoveAll(tmpBase)

	stage := filepath.Join(tmpBase, "stage")
	err = Restore(ctx, RestoreOptions{
		KitPath:               kitPath,
		Stage:                 stage,
		Repository:            opts.Repository,
		RemoteCredentialsFile: opts.RemoteCredentialsFile,
		RemotePasswordFile:    opts.RemotePasswordFile,
		Restic:                opts.Restic,
		RemoteRestic:          opts.RemoteRestic,
		CheckDatabase:         opts.CheckDatabase,
	})
	if err == nil && opts.SandboxCheck != nil {
		err = opts.SandboxCheck(ctx, stage)
	}
	finished := nowFn()
	durationMS := finished.Sub(started).Milliseconds()
	if durationMS < 0 {
		durationMS = 0
	}
	rpoSec := int64(finished.Sub(summary.CreatedAt).Seconds())
	if rpoSec < 0 {
		rpoSec = 0
	}
	if err != nil {
		if opts.Root != "" {
			_ = recordRestoreVerification(opts.Root, finished, "failed", durationMS, rpoSec)
			finishVerifyOp(opts.Root, op, hasOp, "failed", err)
			emitVerifyEvent(ctx, opts.Root, summary.SnapshotID, durationMS, rpoSec, err)
		}
		return VerifyRestoreResult{}, err
	}
	if opts.Root != "" {
		_ = recordRestoreVerification(opts.Root, finished, "verified", durationMS, rpoSec)
		finishVerifyOp(opts.Root, op, hasOp, "verified", nil)
		emitVerifyEvent(ctx, opts.Root, summary.SnapshotID, durationMS, rpoSec, nil)
	}
	return VerifyRestoreResult{
		SnapshotID:         summary.SnapshotID,
		KitPath:            kitPath,
		DatabaseEngine:     summary.DatabaseEngine,
		VerifiedAt:         finished,
		DurationMS:         durationMS,
		SnapshotAgeSeconds: rpoSec,
	}, nil
}

func finishVerifyOp(root string, op operations.Operation, hasOp bool, state string, err error) {
	if root != "" && hasOp {
		_ = operations.Finish(root, op, state, err)
	}
}

func emitVerifyEvent(ctx context.Context, root, snapID string, durationMS, rpoSec int64, err error) {
	ev := observability.Event{
		Severity: observability.SeverityInfo,
		Category: "restore-verify",
		Summary:  fmt.Sprintf("isolated restore verification succeeded (snapshot=%s, rto=%dms, rpo=%ds)", snapID, durationMS, rpoSec),
	}
	if err != nil {
		ev.Severity = observability.SeverityCritical
		ev.Summary = "isolated restore verification failed"
		ev.Detail = err.Error()
	}
	if cfg, cfgErr := config.Read(filepath.Join(root, "config.json")); cfgErr == nil {
		_ = observability.Dispatcher{}.Dispatch(ctx, root, cfg, ev, err != nil)
		return
	}
	_ = observability.RecordEvent(root, ev)
}
