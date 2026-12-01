// Package lifecycle implements safe updates, compatibility checks, and controlled removal.
package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/recovery"
)

const RollbackDataLossConfirmation = "accept-post-update-data-loss"

type RecoveryPlan struct {
	Deployment          string    `json:"deployment"`
	DatabaseEngine      string    `json:"databaseEngine"`
	PreUpdateSnapshotID string    `json:"preUpdateSnapshotID"`
	PreUpdateKitPath    string    `json:"preUpdateKitPath"`
	Repository          string    `json:"repository"`
	CreatedAt           time.Time `json:"createdAt"`
	DataLossWarning     string    `json:"dataLossWarning"`
	Commands            []string  `json:"commands"`
}

type UpdatePlan struct {
	Deployment          string            `json:"deployment"`
	Policy              string            `json:"policy"`
	UnattendedAllowed   bool              `json:"unattendedAllowed"`
	MajorOrSchemaChange bool              `json:"majorOrSchemaChange"`
	HasUpdates          bool              `json:"hasUpdates"`
	Changes             []ComponentChange `json:"changes"`
	Current             Catalog           `json:"current"`
	Target              Catalog           `json:"target"`
	RecoveryPlan        *RecoveryPlan     `json:"recoveryPlan,omitempty"`
}

type UpdateOptions struct {
	Root         string
	CatalogPath  string
	Target       *Catalog
	Repository   string
	PasswordFile string
	KitParent    string
	PreUpdateKit string
	Apply        bool
	Unattended   bool
}

type UpdateResult struct {
	Plan         UpdatePlan    `json:"plan"`
	Applied      bool          `json:"applied"`
	RecoveryPlan *RecoveryPlan `json:"recoveryPlan,omitempty"`
}

type UpdateDeps struct {
	Run              compose.Runner
	NFT              networkpolicy.Executor
	Observe          func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error)
	Backup           func(context.Context, recovery.BackupOptions) (recovery.BackupResult, error)
	ValidateIsolated func(ctx context.Context, root string, cfg config.Config, policy networkpolicy.Policy, target Catalog) error
	Now              func() time.Time
}

type RollbackOptions struct {
	Root            string
	Stage           string
	Repository      string
	CredentialsFile string
	RemotePassword  string
	ConfirmDataLoss string
	RestoreFunc     func(context.Context, recovery.RestoreOptions) error
}

func UpdateRecoveryPath(root string) string {
	return filepath.Join(deployment.StateDir(root), "update-recovery.json")
}

// PlanUpdate computes a compatibility-checked update plan without mutating live infrastructure.
func PlanUpdate(root string, target Catalog) (UpdatePlan, error) {
	rec, err := deployment.Read(root)
	if err != nil {
		return UpdatePlan{}, err
	}
	if rec.Phase != "applied" {
		return UpdatePlan{}, errors.New("deployment must be applied before updating")
	}
	cfg, err := config.Read(filepath.Join(root, "config.json"))
	if err != nil {
		return UpdatePlan{}, err
	}
	cur, err := ReadCurrentCatalog(root, rec)
	if err != nil {
		return UpdatePlan{}, err
	}
	compat, err := CheckCompatibility(cur, target, cfg.DatabaseEngine(), cfg.HasRemoteProvider())
	if err != nil {
		return UpdatePlan{}, err
	}
	policy := cfg.EffectiveUpdatePolicy()
	outboundAllowed := cfg.EffectiveOutbound().Updates
	unattendedAllowed := policy == config.UpdatePolicyUnattended && !compat.MajorOrSchemaChange && outboundAllowed
	return UpdatePlan{
		Deployment:          rec.Name,
		Policy:              policy,
		UnattendedAllowed:   unattendedAllowed,
		MajorOrSchemaChange: compat.MajorOrSchemaChange,
		HasUpdates:          compat.HasUpdates,
		Changes:             compat.Changes,
		Current:             cur,
		Target:              target,
	}, nil
}

// ApplyUpdate executes the safe update pipeline: pre-update verified recovery point,
// isolated candidate validation, atomic live update, and explicit data-aware failure plan.
func ApplyUpdate(ctx context.Context, opts UpdateOptions, deps UpdateDeps) (UpdateResult, error) {
	target, err := resolveTargetCatalog(opts)
	if err != nil {
		return UpdateResult{}, err
	}
	plan, err := PlanUpdate(opts.Root, target)
	if err != nil {
		return UpdateResult{}, err
	}
	cfg, err := config.Read(filepath.Join(opts.Root, "config.json"))
	if err != nil {
		return UpdateResult{}, err
	}
	if opts.Unattended {
		if cfg.EffectiveUpdatePolicy() != config.UpdatePolicyUnattended {
			return UpdateResult{Plan: plan}, errors.New("unattended updates are disabled by updates.policy")
		}
		if !cfg.EffectiveOutbound().Updates {
			return UpdateResult{Plan: plan}, errors.New("unattended updates are blocked by networking.outbound.updates=false")
		}
		if plan.MajorOrSchemaChange {
			return UpdateResult{Plan: plan}, errors.New("unattended update blocked: major or schema-changing update requires explicit operator approval")
		}
	}
	if !opts.Apply || !plan.HasUpdates {
		return UpdateResult{Plan: plan, Applied: false}, nil
	}
	unlock, err := deployment.AcquireLock(opts.Root)
	if err != nil {
		return UpdateResult{Plan: plan}, err
	}
	defer unlock()
	op, err := operations.Begin(opts.Root, "update", "pre-update-backup")
	if err != nil {
		return UpdateResult{Plan: plan}, err
	}
	rec, err := deployment.Read(opts.Root)
	if err != nil {
		_ = operations.Finish(opts.Root, op, "failed", err)
		return UpdateResult{Plan: plan}, err
	}
	policy, err := networkpolicy.New(rec.Policy)
	if err != nil {
		_ = operations.Finish(opts.Root, op, "failed", err)
		return UpdateResult{Plan: plan}, err
	}
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	rPlan, err := ensurePreUpdatePoint(ctx, opts, cfg, deps, now)
	if err != nil {
		_ = operations.Finish(opts.Root, op, "aborted-no-recovery-point", err)
		emitUpdateEvent(ctx, opts.Root, cfg, observability.SeverityWarning, "update aborted: pre-update recovery point failed", err.Error())
		return UpdateResult{Plan: plan}, err
	}
	plan.RecoveryPlan = &rPlan
	if err := writePrivateJSON(UpdateRecoveryPath(opts.Root), rPlan); err != nil {
		_ = operations.Finish(opts.Root, op, "aborted", err)
		return UpdateResult{Plan: plan, RecoveryPlan: &rPlan}, err
	}
	op, _ = operations.Advance(opts.Root, op, "isolated-validation")
	validator := deps.ValidateIsolated
	if validator == nil {
		validator = defaultIsolatedValidation
	}
	if err := validator(ctx, opts.Root, cfg, policy, target); err != nil {
		_ = operations.Finish(opts.Root, op, "aborted-isolated-validation-failed", err)
		emitUpdateEvent(ctx, opts.Root, cfg, observability.SeverityCritical, "update aborted in isolated validation; live vault untouched", err.Error())
		return UpdateResult{Plan: plan, RecoveryPlan: &rPlan}, fmt.Errorf("isolated candidate validation failed (live stack untouched): %w", err)
	}
	op, _ = operations.Advance(opts.Root, op, "apply")
	if err := applyLiveUpdate(ctx, opts.Root, cfg, rec, policy, target, deps); err != nil {
		_ = operations.Finish(opts.Root, op, "degraded-update-failed", err)
		emitUpdateEvent(ctx, opts.Root, cfg, observability.SeverityCritical,
			"live update failed; blind downgrade blocked — follow data-aware recovery plan",
			fmt.Sprintf("snapshot=%s kit=%s error=%s", rPlan.PreUpdateSnapshotID, rPlan.PreUpdateKitPath, err.Error()))
		return UpdateResult{Plan: plan, RecoveryPlan: &rPlan}, fmt.Errorf("%w; blind downgrade blocked — inspect recovery plan at %s", err, UpdateRecoveryPath(opts.Root))
	}
	_ = operations.Finish(opts.Root, op, "applied", nil)
	emitUpdateEvent(ctx, opts.Root, cfg, observability.SeverityInfo, "update applied and verified", "vaultwarden="+target.Vaultwarden.Version)
	return UpdateResult{Plan: plan, Applied: true, RecoveryPlan: &rPlan}, nil
}

// RollbackUpdate stages the pre-update recovery point after an explicit data-loss confirmation.
func RollbackUpdate(ctx context.Context, opts RollbackOptions) (RecoveryPlan, error) {
	if opts.ConfirmDataLoss != RollbackDataLossConfirmation {
		return RecoveryPlan{}, errors.New("explicit --confirm-data-loss " + RollbackDataLossConfirmation + " is required to stage pre-update rollback")
	}
	var rPlan RecoveryPlan
	raw, err := readPrivateBytes(UpdateRecoveryPath(opts.Root))
	if err != nil {
		return rPlan, fmt.Errorf("no pre-update recovery plan found: %w", err)
	}
	if err := json.Unmarshal(raw, &rPlan); err != nil {
		return rPlan, errors.New("pre-update recovery plan is invalid")
	}
	restoreFn := opts.RestoreFunc
	if restoreFn == nil {
		restoreFn = recovery.Restore
	}
	err = restoreFn(ctx, recovery.RestoreOptions{
		KitPath:               rPlan.PreUpdateKitPath,
		Stage:                 opts.Stage,
		Repository:            opts.Repository,
		RemoteCredentialsFile: opts.CredentialsFile,
		RemotePasswordFile:    opts.RemotePassword,
	})
	return rPlan, err
}
