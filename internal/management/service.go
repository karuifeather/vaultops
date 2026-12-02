// Package management provides the shared operation engine invoked by both
// the VaultOps CLI and the optional authenticated management API.
package management

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/recovery"
)

// ErrConflict indicates an exclusive deployment lock is already held.
var ErrConflict = deployment.ErrOperationInProgress

// Deps holds injectable runtime adapters for deterministic testing.
type Deps struct {
	NFT            networkpolicy.Executor
	Observe        func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error)
	ComposeRun     compose.Runner
	Remediate      func(context.Context, string, string, compose.Runner) error
	BackupObserve  func(string) (string, error)
	BackupDetail   func(string) (recovery.BackupStatusDetail, error)
	BackupRun      func(context.Context, recovery.BackupOptions) (recovery.BackupResult, error)
	RestoreVerify  func(context.Context, recovery.VerifyRestoreOptions) (recovery.VerifyRestoreResult, error)
	UpdateApply    func(context.Context, lifecycle.UpdateOptions, lifecycle.UpdateDeps) (lifecycle.UpdateResult, error)
	Discover       func(context.Context, []string, int, inventory.TCPProber, inventory.Runner) ([]inventory.DiscoveryResult, error)
	RemoteProvider access.ProviderAdapter
	CheckLocal     func(context.Context) error
	Runner         func(context.Context, ...string) ([]byte, error)
	Now            func() time.Time
}

// Service coordinates VaultOps lifecycle, access, recovery, and inventory operations.
type Service struct {
	Root       string
	ConfigPath string
	Deps       Deps
}

// NewService constructs a Service for a deployment root with safe production defaults.
func NewService(root, cfgPath string, deps Deps) *Service {
	if cfgPath == "" && root != "" {
		cfgPath = filepath.Join(root, "config.json")
	}
	if deps.Runner == nil {
		deps.Runner = defaultCommandOutput
	}
	if deps.NFT == nil {
		deps.NFT = defaultCommandInput
	}
	if deps.Observe == nil {
		deps.Observe = compose.Observe
	}
	if deps.ComposeRun == nil {
		deps.ComposeRun = compose.CommandOutput
	}
	if deps.Remediate == nil {
		deps.Remediate = compose.Remediate
	}
	if deps.BackupDetail == nil && deps.BackupObserve == nil {
		deps.BackupDetail = recovery.ObserveDetail
	}
	if deps.BackupObserve == nil {
		deps.BackupObserve = recovery.Observe
	}
	if deps.BackupRun == nil {
		deps.BackupRun = recovery.Backup
	}
	if deps.RestoreVerify == nil {
		deps.RestoreVerify = recovery.VerifyRestore
	}
	if deps.UpdateApply == nil {
		deps.UpdateApply = lifecycle.ApplyUpdate
	}
	if deps.Discover == nil {
		deps.Discover = inventory.Discover
	}
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{Root: root, ConfigPath: cfgPath, Deps: deps}
}

func (s *Service) effectiveConfigPath() string {
	if s.ConfigPath != "" {
		return s.ConfigPath
	}
	return filepath.Join(s.Root, "config.json")
}

func (s *Service) readConfig() (config.Config, error) {
	return config.Read(s.effectiveConfigPath())
}

func (s *Service) hostname(name string) string {
	if c, err := s.readConfig(); err == nil {
		return c.EffectiveHostname()
	}
	return compose.Hostname(name)
}

func (s *Service) appendActorAudit(actor, opID, action, result, state, detail string) {
	if actor == "" {
		return
	}
	_ = operations.AppendAudit(s.Root, operations.AuditEntry{
		Timestamp:      s.Deps.Now(),
		OperationID:    opID,
		Actor:          actor,
		Action:         action,
		Result:         result,
		EffectiveState: state,
		Detail:         detail,
	})
}

// IsConflict reports whether err is caused by an exclusive operation lock conflict.
func IsConflict(err error) bool {
	return errors.Is(err, deployment.ErrOperationInProgress)
}

func defaultCommandOutput(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, args[0], args[1:]...).Output()
}

func defaultCommandInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = bytes.NewReader(input)
	return cmd.Output()
}
