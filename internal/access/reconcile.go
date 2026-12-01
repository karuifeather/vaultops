package access

import (
	"context"
	"errors"
	"os"

	"vaultops.local/foundation/internal/operations"
)

func (m Manager) ReconcileBoot(ctx context.Context) (Record, error) {
	op, opErr := operations.Begin(m.Root, "access-reconcile", "inspect")
	cur, readErr := Read(m.Root)
	if readErr != nil {
		return m.reconcileUnreadable(ctx, op, opErr, readErr)
	}
	rec := cur
	if opErr == nil {
		rec.OperationID = op.ID
	}
	rec.UpdatedAt = m.now()
	if cur.State == StateLockdown || cur.Desired == DesiredLockdown {
		rec.State = StateLockdown
		rec.Desired = DesiredLockdown
		err := m.enforceClosed(ctx, &rec)
		_ = Write(m.Root, rec)
		if opErr == nil {
			_ = operations.Finish(m.Root, op, rec.State, err)
		}
		return rec, err
	}
	if cur.State == StateEnabling || cur.State == StateDisabling || !m.ConfigEnabled || cur.Desired != DesiredEnabled {
		return m.reconcileClosed(ctx, cur, rec, op, opErr)
	}
	return m.reconcileEnabled(ctx, rec, op, opErr)
}

func (m Manager) reconcileUnreadable(ctx context.Context, op operations.Operation, opErr, readErr error) (Record, error) {
	rec := DefaultRecord(m.ProviderName, m.Hostname)
	if !os.IsNotExist(readErr) {
		rec.State = StateDegraded
		rec.Reason = "corrupt access state failed closed"
	}
	err := m.enforceClosed(ctx, &rec)
	if err != nil {
		rec.State = StateDegraded
	}
	_ = Write(m.Root, rec)
	if opErr == nil {
		_ = operations.Finish(m.Root, op, rec.State, errors.Join(readErr, err))
	}
	return rec, err
}

func (m Manager) reconcileClosed(ctx context.Context, cur, rec Record, op operations.Operation, opErr error) (Record, error) {
	rec.State = StateDisabled
	rec.Desired = DesiredDisabled
	if cur.State == StateEnabling || cur.State == StateDisabling {
		rec.Reason = "interrupted remote transition failed closed"
	} else if cur.State == StateDegraded {
		rec.State = StateDegraded
	}
	err := m.enforceClosed(ctx, &rec)
	if err != nil {
		rec.State = StateDegraded
		rec.Reason = operations.Sanitize(err.Error())
	}
	_ = Write(m.Root, rec)
	if opErr == nil {
		_ = operations.Finish(m.Root, op, rec.State, err)
	}
	return rec, err
}

func (m Manager) reconcileEnabled(ctx context.Context, rec Record, op operations.Operation, opErr error) (Record, error) {
	if err := m.Fence.CloseRemote(ctx); err != nil {
		return m.reconcileFailClosed(ctx, rec, op, opErr, err)
	}
	if err := m.Connector.Start(ctx); err != nil {
		return m.reconcileFailClosed(ctx, rec, op, opErr, err)
	}
	if err := m.Fence.OpenRemote(ctx); err != nil {
		return m.reconcileFailClosed(ctx, rec, op, opErr, err)
	}
	if err := m.Fence.VerifyRemoteOpen(ctx); err != nil {
		return m.reconcileFailClosed(ctx, rec, op, opErr, err)
	}
	rec.OriginFence = FenceOpen
	rec.Connector = ConnectorRunning
	rec.State = StateEnabled
	rec.Reason = ""
	err := Write(m.Root, rec)
	if opErr == nil {
		_ = operations.Finish(m.Root, op, rec.State, err)
	}
	return rec, err
}

func (m Manager) reconcileFailClosed(ctx context.Context, rec Record, op operations.Operation, opErr, cause error) (Record, error) {
	m.failClosed(ctx, &rec, cause.Error())
	_ = Write(m.Root, rec)
	if opErr == nil {
		_ = operations.Finish(m.Root, op, rec.State, cause)
	}
	return rec, cause
}

func (m Manager) enforceClosed(ctx context.Context, rec *Record) error {
	fenceErr := m.Fence.CloseRemote(ctx)
	connErr := m.Connector.Stop(ctx)
	verifyErr := m.Fence.VerifyRemoteClosed(ctx)
	if verifyErr == nil {
		rec.OriginFence = FenceClosed
	} else {
		rec.OriginFence = FenceUnknown
	}
	running, runErr := m.Connector.Running(ctx)
	if runErr != nil || running {
		rec.Connector = ConnectorUnknown
		if running {
			rec.Connector = ConnectorRunning
		}
		connErr = errors.Join(connErr, errors.New("remote connector still running"))
	} else {
		rec.Connector = ConnectorStopped
	}
	return errors.Join(fenceErr, verifyErr, connErr)
}

func (m Manager) failClosed(ctx context.Context, rec *Record, reason string) {
	rec.State = StateDegraded
	rec.Reason = operations.Sanitize(reason)
	_ = m.enforceClosed(ctx, rec)
	rec.UpdatedAt = m.now()
}
