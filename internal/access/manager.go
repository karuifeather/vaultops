package access

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"vaultops.local/foundation/internal/operations"
)

type FenceController interface {
	OpenRemote(context.Context) error
	CloseRemote(context.Context) error
	VerifyRemoteClosed(context.Context) error
	VerifyRemoteOpen(context.Context) error
}

type ConnectorController interface {
	Start(context.Context) error
	Stop(context.Context) error
	Running(context.Context) (bool, error)
}

type ProviderAdapter interface {
	ReconcileEnable(context.Context) error
	VerifyExternal(ctx context.Context, expectReachable bool) (string, error)
}

type Manager struct {
	Root          string
	ConfigEnabled bool
	ProviderName  string
	Hostname      string
	Fence         FenceController
	Connector     ConnectorController
	Provider      ProviderAdapter
	CheckLocal    func(context.Context) error
	Now           func() time.Time
}

func (m Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m Manager) Enable(ctx context.Context) (Record, error) {
	if !m.ConfigEnabled || m.ProviderName == "" {
		return Record{}, errors.New("remote access is disabled by deployment configuration")
	}
	cur, err := EnsureInitialized(m.Root, m.ProviderName, m.Hostname)
	if err != nil {
		return Record{}, err
	}
	if cur.State == StateLockdown || cur.Desired == DesiredLockdown {
		return cur, errors.New("emergency lockdown is active; run explicit unlock first")
	}
	op, err := operations.Begin(m.Root, "access-enable", "preflight")
	if err != nil {
		return cur, err
	}
	rec := Record{
		State: StateEnabling, Desired: DesiredEnabled, Provider: m.ProviderName, Hostname: m.Hostname,
		OriginFence: FenceClosed, Connector: ConnectorStopped, ExternalCheck: ExternalUnverified,
		OperationID: op.ID, UpdatedAt: m.now(),
	}
	if err := Write(m.Root, rec); err != nil {
		_ = operations.Finish(m.Root, op, cur.State, err)
		return cur, err
	}
	if err := m.enableSteps(ctx, &op, &rec); err != nil {
		m.failClosed(ctx, &rec, err.Error())
		_ = Write(m.Root, rec)
		_ = operations.Finish(m.Root, op, rec.State, err)
		return rec, err
	}
	rec.State = StateEnabled
	rec.Reason = ""
	rec.UpdatedAt = m.now()
	if err := Write(m.Root, rec); err != nil {
		_ = operations.Finish(m.Root, op, rec.State, err)
		return rec, err
	}
	_ = operations.Finish(m.Root, op, rec.State, nil)
	return rec, nil
}

func (m Manager) enableSteps(ctx context.Context, op *operations.Operation, rec *Record) error {
	if m.CheckLocal != nil {
		if err := m.CheckLocal(ctx); err != nil {
			return fmt.Errorf("local vault health check failed before remote enable: %w", err)
		}
	}
	var err error
	*op, err = operations.Advance(m.Root, *op, "connector")
	if err != nil {
		return err
	}
	if err := m.Fence.CloseRemote(ctx); err != nil {
		return fmt.Errorf("cannot verify initial closed origin fence: %w", err)
	}
	if err := m.Connector.Start(ctx); err != nil {
		return fmt.Errorf("cannot start remote connector behind closed fence: %w", err)
	}
	rec.Connector = ConnectorRunning
	*op, err = operations.Advance(m.Root, *op, "fencing")
	if err != nil {
		return err
	}
	if err := m.Fence.OpenRemote(ctx); err != nil {
		return fmt.Errorf("cannot open remote origin fence: %w", err)
	}
	if err := m.Fence.VerifyRemoteOpen(ctx); err != nil {
		return fmt.Errorf("remote origin fence verification failed: %w", err)
	}
	rec.OriginFence = FenceOpen
	*op, err = operations.Advance(m.Root, *op, "verify")
	if err != nil {
		return err
	}
	if m.Provider != nil {
		if err := m.Provider.ReconcileEnable(ctx); err != nil {
			return fmt.Errorf("remote provider reconciliation failed: %w", err)
		}
		extState, extErr := m.Provider.VerifyExternal(ctx, true)
		if extState != "" {
			rec.ExternalCheck = extState
		}
		if extErr != nil {
			return fmt.Errorf("external remote verification failed: %w", extErr)
		}
	}
	running, err := m.Connector.Running(ctx)
	if err != nil || !running {
		return errors.New("remote connector is not running after enable")
	}
	return nil
}

func (m Manager) Disable(ctx context.Context) (Record, error) {
	return m.closeAccess(ctx, "access-disable", DesiredDisabled, StateDisabled)
}

func (m Manager) Lockdown(ctx context.Context) (Record, error) {
	return m.closeAccess(ctx, "access-lockdown", DesiredLockdown, StateLockdown)
}

func (m Manager) closeAccess(ctx context.Context, kind, desired, targetState string) (Record, error) {
	cur, readErr := Read(m.Root)
	if readErr != nil && !os.IsNotExist(readErr) {
		cur = DefaultRecord(m.ProviderName, m.Hostname)
	}
	if cur.State == StateLockdown && desired != DesiredLockdown {
		desired = DesiredLockdown
		targetState = StateLockdown
	}
	op, err := operations.Begin(m.Root, kind, "fencing")
	if err != nil {
		return cur, err
	}
	interim := StateDisabling
	if desired == DesiredLockdown {
		interim = StateLockdown
	}
	rec := Record{
		State: interim, Desired: desired, Provider: m.ProviderName, Hostname: m.Hostname,
		OriginFence: FenceUnknown, Connector: ConnectorUnknown, ExternalCheck: ExternalUnverified,
		OperationID: op.ID, UpdatedAt: m.now(),
	}
	if err := Write(m.Root, rec); err != nil {
		_ = operations.Finish(m.Root, op, cur.State, err)
		return cur, err
	}
	closeErr := m.enforceClosed(ctx, &rec)
	if m.Provider != nil {
		extState, _ := m.Provider.VerifyExternal(ctx, false)
		if extState != "" {
			rec.ExternalCheck = extState
		}
	}
	if m.CheckLocal != nil {
		if lanErr := m.CheckLocal(ctx); lanErr != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("local LAN path unhealthy: %w", lanErr))
		}
	}
	if closeErr != nil {
		if desired != DesiredLockdown {
			rec.State = StateDegraded
		}
		rec.Reason = operations.Sanitize(closeErr.Error())
	} else {
		rec.State = targetState
		rec.Reason = ""
	}
	rec.UpdatedAt = m.now()
	if wErr := Write(m.Root, rec); wErr != nil {
		closeErr = errors.Join(closeErr, wErr)
	}
	_ = operations.Finish(m.Root, op, rec.State, closeErr)
	return rec, closeErr
}

func (m Manager) Unlock(ctx context.Context, confirm string) (Record, error) {
	if confirm != UnlockConfirmation {
		return Record{}, errors.New("explicit unlock confirmation is required")
	}
	cur, err := Read(m.Root)
	if err != nil {
		return Record{}, err
	}
	if cur.State != StateLockdown {
		return cur, errors.New("deployment is not in emergency lockdown")
	}
	op, err := operations.Begin(m.Root, "access-unlock", "verify-closed")
	if err != nil {
		return cur, err
	}
	rec := cur
	rec.OperationID = op.ID
	rec.UpdatedAt = m.now()
	if err := m.enforceClosed(ctx, &rec); err != nil {
		rec.Reason = operations.Sanitize(err.Error())
		_ = Write(m.Root, rec)
		_ = operations.Finish(m.Root, op, rec.State, err)
		return rec, err
	}
	rec.State = StateDisabled
	rec.Desired = DesiredDisabled
	rec.Reason = ""
	rec.UpdatedAt = m.now()
	if err := Write(m.Root, rec); err != nil {
		_ = operations.Finish(m.Root, op, StateLockdown, err)
		return cur, err
	}
	_ = operations.Finish(m.Root, op, rec.State, nil)
	return rec, nil
}
